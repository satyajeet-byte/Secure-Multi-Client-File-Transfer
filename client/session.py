import base64
import hashlib
import os
import select
import socket
import tempfile
import uuid
from collections import deque
from pathlib import Path

from shared.protocol import *
from shared.crypto import (encrypt_message, decrypt_message, encrypt_file, decrypt_file,
                           load_public_key, calculate_sha256, generate_rsa_key_pair,
                           serialize_private_key, serialize_public_key)
from shared.security import create_client_ssl_context, hash_password, validate_username, validate_password
from shared.paths import DOWNLOADS, CERTIFICATE, safe_filename
from server.auth import create_authentication_proof
from client.client_keys import (get_private_key_path, get_public_key_path,
                                load_client_private_key, get_client_public_key_pem)

ERROR_TEXT = {
    INVALID_LOGIN: "Invalid username or password.", USERNAME_TAKEN: "Username already registered or online.",
    USER_NOT_FOUND: "User not found or offline.", FILE_NOT_FOUND: "File not found on server.",
    INVALID_COMMAND: "Invalid command or arguments.", INTEGRITY_ERROR: "SHA-256 integrity check failed.",
    INVALID_KEY: "Invalid public key.", NOT_LOGGED_IN: "Not logged in."
}


class RequestError(Exception):
    pass


def b64(data):
    return base64.b64encode(data).decode("ascii")


def unb64(data):
    return base64.b64decode(data, validate=True)


class Session:
    def __init__(self, emit=lambda kind, value: None):
        self.emit = emit
        self.sock = None
        self.username = None
        self.private_key = None
        self.pending = deque()

    def connect(self, host, port, username, password, register=False, certificate=CERTIFICATE):
        if not validate_username(username):
            raise RequestError("Username must contain 3–32 ASCII letters, digits, underscores or hyphens.")
        if not validate_password(password):
            raise RequestError("Password must contain at least 8 characters.")
        private_path = Path(get_private_key_path(username))
        public_path = Path(get_public_key_path(username))
        new_keys = not private_path.exists() and not public_path.exists()
        if new_keys:
            private, public = generate_rsa_key_pair()
            pem = serialize_public_key(public)
        else:
            try:
                private = load_client_private_key(username, password)
                pem = get_client_public_key_pem(username)
                if pem != serialize_public_key(private.public_key()):
                    raise ValueError("Keypair mismatch")
            except Exception as exc:
                raise RequestError("Cannot unlock local keys. Check your password or restore your keypair; keys were not changed.") from exc
        try:
            context = create_client_ssl_context(str(certificate))
            with socket.create_connection((host, int(port)), timeout=15) as raw:
                self.sock = context.wrap_socket(raw, server_hostname=host)
            self.sock.settimeout(30)
            if register:
                self.send(LOGIN, "REGISTER", username, hash_password(password), b64(pem))
            else:
                self.send(LOGIN, username)
                command, args = self.read()
                if command != OK or len(args) != 2:
                    raise ConnectionError("Invalid authentication challenge.")
                key = hashlib.pbkdf2_hmac("sha256", password.encode(), unb64(args[1]), 600000, dklen=32)
                proof = create_authentication_proof(key, username, unb64(args[0]), pem)
                self.send(LOGIN, b64(proof), b64(pem))
            command, args = self.read()
            if command != LOGIN_OK:
                raise ConnectionError("Authentication response was unexpected.")
            if new_keys:
                private_path.parent.mkdir(parents=True, exist_ok=True)
                with private_path.open("xb") as file:
                    file.write(serialize_private_key(private, password))
                try:
                    with public_path.open("xb") as file:
                        file.write(pem)
                except Exception:
                    private_path.unlink(missing_ok=True)
                    raise
            self.username = username
            self.private_key = private
            self.emit("status", f"TLS {self.sock.version()} verified • Signed in as {username}")
        except Exception:
            self.close()
            raise

    def close(self):
        if self.sock is not None:
            clear_socket_buffer(self.sock)
            try:
                self.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.sock.close()
        self.sock = None
        self.username = None
        self.private_key = None
        self.pending.clear()

    def send(self, command, *args):
        self.sock.sendall(create_message(command, *args).encode())

    def read(self):
        try:
            message = receive_message(self.sock)
        except ValueError as exc:
            raise ConnectionError("Invalid server protocol frame.") from exc
        if message is None:
            raise ConnectionError("Server disconnected.")
        command, args = parse_message(message)
        if command == ERROR:
            code = args[0] if args else "UNKNOWN"
            raise RequestError(ERROR_TEXT.get(code, f"Server error: {code}"))
        return command, args

    def event(self, command, args):
        if command == MSG and len(args) == 2:
            try:
                wrapped, nonce, cipher = (unb64(part) for part in args[1].split(":"))
                message = decrypt_message(wrapped, nonce, cipher, self.private_key)
                self.emit("message", f"Private • {args[0]}: {message}")
            except Exception:
                self.emit("error", f"Private message from {args[0]} failed decryption or authentication.")
            return True
        if command == BROADCAST and len(args) == 2:
            self.emit("message", f"Broadcast • {args[0]}: {args[1]}")
            return True
        if command == SEND and len(args) == 4:
            self.pending.append(args)
            return True
        return False

    def response(self, expected, operation=None):
        while True:
            command, args = self.read()
            if self.event(command, args):
                continue
            if command != expected or (operation is not None and (not args or args[0] != operation)):
                raise ConnectionError(f"Unexpected protocol response: {command}")
            return args

    def poll(self, timeout=0.1):
        if self.pending:
            self.receive_transfer(self.pending.popleft())
            return
        if has_buffered_message(self.sock) or self.sock.pending() or select.select([self.sock], [], [], timeout)[0]:
            command, args = self.read()
            if not self.event(command, args):
                raise ConnectionError(f"Unexpected server message: {command}")

    def list_users(self):
        self.send(LIST)
        users = self.response(OK, LIST)[1:]
        self.emit("users", users)
        return users

    def list_files(self):
        self.send(FILES)
        files = self.response(OK, FILES)[1:]
        self.emit("files", files)
        return files

    def peer_key(self, username):
        if not validate_username(username):
            raise RequestError("Select a valid recipient.")
        self.send(GET_PUBLIC_KEY, username)
        args = self.response(OK, GET_PUBLIC_KEY)
        if len(args) != 3 or args[1] != username:
            raise ConnectionError("Invalid peer key response.")
        return load_public_key(unb64(args[2]))

    def message(self, username, text):
        if not text.strip() or len(text.encode()) > 64000:
            raise RequestError("Enter a message of up to 64 KB.")
        payload = ":".join(b64(part) for part in encrypt_message(text, self.peer_key(username)))
        self.send(MSG, username, payload)
        self.response(OK, MSG)
        self.emit("message", f"Private • You → {username}: {text}")

    def broadcast(self, text):
        if not text.strip() or len(text.encode()) > 64000 or any(c in text for c in "|\r\n"):
            raise RequestError("Enter a single-line broadcast (up to 64 KB) without pipes.")
        self.send(BROADCAST, text)
        self.response(OK, BROADCAST)
        self.emit("message", f"Broadcast • You: {text}")

    def _upload(self, path, remote):
        with open(path, "rb") as file:
            digest = hashlib.sha256()
            for chunk in iter(lambda: file.read(1024 * 1024), b""):
                digest.update(chunk)
            size = file.tell()
            if size > 2 * 1024**3:
                raise RequestError("File exceeds the 2 GiB protocol limit.")
            file.seek(0)
            self.send(UPLOAD, remote, size, digest.hexdigest())
            self.response(READY)
            remaining = size
            while remaining:
                chunk = file.read(min(FILE_CHUNK_SIZE, remaining))
                if not chunk:
                    raise ConnectionError("Local file changed during upload.")
                self.sock.sendall(chunk)
                remaining -= len(chunk)
                self.progress(size - remaining, size)
            self.response(OK, UPLOAD)
            self.emit("progress", 100)
        return digest.hexdigest()

    def upload(self, path):
        path = Path(path)
        if not path.is_file():
            raise RequestError("Local file does not exist.")
        name = safe_filename(path.name)
        if name.startswith(".") or name.endswith(".enc"):
            raise RequestError("Hidden filenames and .enc are reserved on the server.")
        digest = self._upload(path, name)
        self.emit("transfer", f"Uploaded {name} • SHA-256 verified by server: {digest}")
        self.list_files()

    def send_file(self, username, path):
        path = Path(path)
        if not path.is_file():
            raise RequestError("Local file does not exist.")
        display = safe_filename(path.name + ".enc")
        public = self.peer_key(username)
        if path.stat().st_size > 100 * 1024**2:
            raise RequestError("Encrypted relay is limited to 100 MiB to bound memory use.")
        with tempfile.TemporaryDirectory() as directory:
            remote = uuid.uuid4().hex + ".enc"
            encrypted = Path(directory) / remote
            digest = encrypt_file(path, encrypted, public)
            self._upload(encrypted, remote)
            self.send(SEND, username, remote, digest, display)
            self.response(OK, SEND)
        self.emit("transfer", f"Encrypted file {path.name} queued for {username}. Recipient verifies SHA-256 on reception.")

    def progress(self, done, total):
        # Reduce GUI queue traffic to one event per percentage point.
        percent = int(done * 100 / total) if total else 100
        if getattr(self, "last_progress", None) != percent:
            self.last_progress = percent
            self.emit("progress", percent)

    def receive_file(self, size, directory):
        if not 0 <= size <= 2 * 1024**3:
            raise ConnectionError("Invalid incoming file size.")
        directory.mkdir(parents=True, exist_ok=True)
        temp = None
        try:
            with tempfile.NamedTemporaryFile(dir=directory, prefix=".receiving-", delete=False) as file:
                temp = Path(file.name)
                remaining = size
                while remaining:
                    chunk = receive_chunk(self.sock, min(FILE_CHUNK_SIZE, remaining))
                    if not chunk:
                        raise ConnectionError("Server disconnected during transfer.")
                    file.write(chunk)
                    remaining -= len(chunk)
                    self.progress(size - remaining, size)
            self.emit("progress", 100)
            return temp
        except Exception:
            if temp is not None:
                temp.unlink(missing_ok=True)
            raise

    @property
    def download_dir(self):
        return DOWNLOADS / self.username

    def save_verified(self, temp, name):
        destination = self.download_dir / safe_filename(name)
        index = 1
        while destination.exists():
            destination = self.download_dir / f"{Path(name).stem} ({index}){Path(name).suffix}"
            index += 1
        os.replace(temp, destination)
        return destination

    def download(self, name):
        safe_filename(name)
        self.send(DOWNLOAD, name, "SHA256")
        args = self.response(OK, DOWNLOAD)
        if len(args) != 3:
            raise ConnectionError("Server did not provide a SHA-256 digest.")
        self.send(READY)
        temp = self.receive_file(int(args[1]), self.download_dir)
        try:
            digest = calculate_sha256(temp)
            if digest != args[2].lower():
                raise RequestError("Download failed SHA-256 verification; file discarded.")
            destination = self.save_verified(temp, name)
            self.emit("transfer", f"Downloaded {destination.name} • SHA-256 verified: {digest}")
        finally:
            temp.unlink(missing_ok=True)

    def receive_transfer(self, args):
        sender, name, size, expected = args
        self.send(READY, SEND)
        response = self.response(OK, SEND)
        if len(response) != 2 or int(response[1]) != int(size):
            raise ConnectionError("Incoming transfer size mismatch.")
        if int(size) > 100 * 1024**2 + 4096:
            raise ConnectionError("Incoming encrypted file exceeds the supported relay limit.")
        temp = self.receive_file(int(size), self.download_dir)
        plain = None
        try:
            safe_filename(name)
            if not name.endswith(".enc") or not expected:
                raise ValueError("Expected an encrypted file and SHA-256 digest.")
            with tempfile.NamedTemporaryFile(dir=self.download_dir, prefix=".decrypted-", delete=False) as file:
                plain = Path(file.name)
            digest = decrypt_file(temp, plain, self.private_key)
            if digest.lower() != expected.lower():
                raise ValueError("SHA-256 digest mismatch.")
            destination = self.save_verified(plain, name[:-4])
            self.emit("transfer", f"Received from {sender}: {destination.name} • SHA-256 verified: {digest}")
        except Exception as exc:
            self.emit("error", f"Rejected file from {sender}: {exc}. Unverified file discarded.")
        finally:
            temp.unlink(missing_ok=True)
            if plain is not None:
                plain.unlink(missing_ok=True)

    def logout(self):
        self.send(LOGOUT)
        self.response(OK, LOGOUT)
        self.close()
