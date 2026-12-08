import os
import socket
import tempfile
import time
import threading
from concurrent.futures import ThreadPoolExecutor
import unittest
from pathlib import Path
from unittest.mock import patch

from certificates.generate import generate
from client import client_keys, session
from client.session import Session, RequestError
from server import auth, server
from shared import protocol, security
from shared.crypto import calculate_sha256, encrypt_file


class SecureTransferTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.cert = generate(self.root / "certificates")
        self.storage = self.root / "storage"
        self.downloads = self.root / "downloads"
        self.database = self.root / "users.json"
        self.patches = [patch.object(auth, "USER_DATABASE", str(self.database)),
                        patch.object(client_keys, "KEY_DIRECTORY", str(self.root / "keys")),
                        patch.object(session, "DOWNLOADS", self.downloads),
                        patch.object(server, "STORAGE_DIR", str(self.storage)),
                        patch.object(server, "create_server_ssl_context", lambda: security.create_server_ssl_context(str(self.cert), str(self.cert.with_name("server.key"))))]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)
        self.runtime = server.ServerRuntime(port=0)
        self.runtime.start()
        self.addCleanup(self.runtime.stop)
        self.events = []

    def connect(self, name, register=True, password="Temporary-test-password", cert=None):
        client = Session(lambda kind, value: self.events.append((name, kind, value)))
        self.addCleanup(client.close)
        client.connect("127.0.0.1", self.runtime.port, name, password, register, cert or self.cert)
        return client

    def until(self, client, condition):
        deadline = time.monotonic() + 8
        while not condition() and time.monotonic() < deadline:
            client.poll(0.05)
        self.assertTrue(condition())

    def test_authentication_duplicate_and_tls(self):
        first = self.connect("user_one")
        path = self.root / "keys" / "user_one" / "private_key.pem"
        before = path.read_bytes()
        with self.assertRaises(RequestError):
            self.connect("user_one", False, "incorrect-password")
        self.assertEqual(before, path.read_bytes())
        with self.assertRaises(RequestError):
            self.connect("user_one", False)
        self.assertEqual(first.list_users(), ["user_one"])
        with self.assertRaises(RequestError):
            self.connect("user_one", True)
        self.assertEqual(first.list_users(), ["user_one"])
        first.logout()
        self.connect("user_one", False)
        foreign = generate(self.root / "foreign")
        with self.assertRaises(Exception):
            self.connect("untrusted", cert=foreign)
        self.assertNotIn("Temporary-test-password", self.database.read_text())

    def test_messages_and_file_sizes(self):
        sender = self.connect("sender_test")
        receiver = self.connect("receiver_test")
        self.assertEqual(sender.list_users(), ["receiver_test", "sender_test"])
        sender.message("receiver_test", "Hello | secure private message")
        sender.broadcast("Hello everyone")
        self.until(receiver, lambda: sum(e[1] == "message" and e[0] == "receiver_test" for e in self.events) == 2)
        for size in (0, 100 * 1024, 1024**2, 10 * 1024**2):
            source = self.root / f"sample {size}.bin"
            source.write_bytes(os.urandom(size))
            sender.upload(source)
            self.assertEqual(calculate_sha256(source), calculate_sha256(self.storage / source.name))
            receiver.download(source.name)
            self.assertEqual(calculate_sha256(source), calculate_sha256(receiver.download_dir / source.name))
            sender.send_file("receiver_test", source)
            peer_file = receiver.download_dir / f"{source.stem} (1){source.suffix}"
            self.until(receiver, peer_file.exists)
            self.assertEqual(calculate_sha256(source), calculate_sha256(peer_file))
        with self.assertRaises(RequestError):
            sender.download("not-present.txt")
        self.assertTrue(sender.list_files())

    def test_tampering_and_wrong_digest(self):
        sender = self.connect("sender_test")
        receiver = self.connect("receiver_test")
        file = self.root / "original.txt"
        file.write_text("integrity check")
        encrypted = self.root / "encrypted.enc"
        digest = encrypt_file(file, encrypted, sender.peer_key("receiver_test"))
        data = bytearray(encrypted.read_bytes())
        data[-1] ^= 1
        encrypted.write_bytes(data)
        sender._upload(encrypted, "tampered.enc")
        sender.send(protocol.SEND, "receiver_test", "tampered.enc", digest, "tampered.txt.enc")
        sender.response(protocol.OK, protocol.SEND)
        self.until(receiver, lambda: any(e[0] == "receiver_test" and e[1] == "error" for e in self.events))
        self.assertFalse((receiver.download_dir / "tampered.txt").exists())
        encrypt_file(file, encrypted, sender.peer_key("receiver_test"))
        sender._upload(encrypted, "wrong-digest.enc")
        sender.send(protocol.SEND, "receiver_test", "wrong-digest.enc", "0" * 64, "wrong.txt.enc")
        sender.response(protocol.OK, protocol.SEND)
        self.until(receiver, lambda: sum(e[0] == "receiver_test" and e[1] == "error" for e in self.events) == 2)
        self.assertFalse((receiver.download_dir / "wrong.txt").exists())
        sender.send(protocol.UPLOAD, "bad.txt", 3, "0" * 64)
        sender.response(protocol.READY)
        sender.sock.sendall(b"abc")
        with self.assertRaises(RequestError):
            sender.response(protocol.OK, protocol.UPLOAD)
        self.assertFalse((self.storage / "bad.txt").exists())
        self.assertEqual(sender.list_users(), ["receiver_test", "sender_test"])

    def test_concurrent_transfers_and_restart(self):
        one = self.connect("client_one")
        two = self.connect("client_two")
        a = self.root / "one.bin"
        b = self.root / "two.bin"
        a.write_bytes(os.urandom(1024**2))
        b.write_bytes(os.urandom(1024**2))
        barrier = threading.Barrier(2)

        def exchange(client, target, source, expected):
            barrier.wait(timeout=5)
            client.send_file(target, source)
            self.until(client, lambda: (client.download_dir / expected.name).exists())
            self.assertEqual(calculate_sha256(expected), calculate_sha256(client.download_dir / expected.name))

        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(exchange, one, "client_two", a, b)
            second = pool.submit(exchange, two, "client_one", b, a)
            first.result(timeout=20)
            second.result(timeout=20)
        self.runtime.stop()
        self.assertEqual(server.active_users, {})
        self.runtime = server.ServerRuntime(port=0)
        self.runtime.start()
        self.addCleanup(self.runtime.stop)
        self.connect("client_one", False)

    def test_buffered_binary_and_control(self):
        left, right = socket.socketpair()
        try:
            right.sendall(b"OK|DOWNLOAD|4\n\x00\xff\nAOK|LIST\n")
            self.assertEqual(protocol.receive_message(left), "OK|DOWNLOAD|4")
            self.assertEqual(protocol.receive_chunk(left, 4), b"\x00\xff\nA")
            self.assertEqual(protocol.receive_message(left), "OK|LIST")
        finally:
            protocol.clear_socket_buffer(left)
            left.close()
            right.close()


if __name__ == "__main__":
    unittest.main()
