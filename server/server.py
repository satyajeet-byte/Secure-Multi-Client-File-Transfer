import base64
import logging
import os
import socket
import ssl
import sys
import tempfile
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from shared.protocol import *
from shared.crypto import calculate_sha256, load_public_key
from shared.paths import STORAGE, safe_filename
from shared.security import create_server_ssl_context, validate_username
from server.auth import (DATABASE_LOCK, load_users, save_users, generate_challenge,
                         verify_authentication_proof, get_password_hash, get_public_key,
                         register_public_key)
from cryptography.hazmat.primitives.asymmetric import rsa

HOST = "127.0.0.1"
PORT = 5000
STORAGE_DIR = str(STORAGE)
active_users = {}
active_public_keys = {}
pending_sends = {}
users_lock = threading.Lock()
sends_lock = threading.Lock()
log = logging.getLogger("transfer.server")


def valid_key(pem):
    key = load_public_key(pem)
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
        raise ValueError("An RSA public key of at least 2048 bits is required.")
    return pem


def register_user_with_hash(username, password_hash, public_key_pem):
    try:
        algorithm, iterations, salt, derived = password_hash.split("$")
        if (not validate_username(username) or algorithm != "pbkdf2_sha256"
                or int(iterations) != 600000 or len(base64.b64decode(salt, validate=True)) != 16
                or len(base64.b64decode(derived, validate=True)) != 32):
            return False
        valid_key(public_key_pem)
    except (ValueError, TypeError):
        return False
    with DATABASE_LOCK:
        users = load_users()
        if username in users:
            return False
        users[username] = {"password_hash": password_hash, "public_key": public_key_pem}
        save_users(users)
    return True


class Peer:
    def __init__(self, sock):
        self.sock = sock
        self.lock = threading.RLock()

    def send(self, command, *args):
        with self.lock:
            self.sock.sendall(create_message(command, *args).encode())

    def read(self):
        message = receive_message(self.sock)
        if message is None:
            raise EOFError("Connection closed")
        return parse_message(message)

    def close(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()

    def send_file(self, path, size):
        with open(path, "rb") as file:
            remaining = size
            while remaining:
                chunk = file.read(min(FILE_CHUNK_SIZE, remaining))
                if not chunk:
                    raise OSError("File changed during transfer")
                self.sock.sendall(chunk)
                remaining -= len(chunk)


def handle_client(client_socket, client_address):
    peer = Peer(client_socket)
    username = None
    admitted = False
    log.info("Client connected: %s", client_address)
    try:
        command, args = peer.read()
        if command != LOGIN:
            peer.send(ERROR, INVALID_LOGIN)
            return
        if len(args) == 4 and args[0] == "REGISTER":
            username, password_hash, encoded = args[1:]
            pem = valid_key(base64.b64decode(encoded, validate=True).decode())
            with users_lock:
                if username in active_users or get_password_hash(username):
                    peer.send(ERROR, USERNAME_TAKEN)
                    return
                if not register_user_with_hash(username, password_hash, pem):
                    peer.send(ERROR, INVALID_LOGIN)
                    return
                with peer.lock:
                    peer.send(LOGIN_OK)
                    active_users[username] = peer
                    active_public_keys[username] = pem
                    admitted = True
            log.info("Registered account: %s", username)
        elif len(args) == 1:
            username = args[0]
            stored = get_password_hash(username)
            if not stored:
                peer.send(ERROR, USER_NOT_FOUND)
                return
            challenge = generate_challenge()
            peer.send(OK, base64.b64encode(challenge).decode(), stored.split("$")[2])
            proof_cmd, proof_args = peer.read()
            if proof_cmd != LOGIN or len(proof_args) != 2:
                peer.send(ERROR, INVALID_LOGIN)
                return
            proof = base64.b64decode(proof_args[0], validate=True)
            pem = valid_key(base64.b64decode(proof_args[1], validate=True).decode())
            if not verify_authentication_proof(username, challenge, pem, proof):
                peer.send(ERROR, INVALID_LOGIN)
                log.warning("Invalid credentials: %s", username)
                return
            with users_lock:
                if username in active_users:
                    peer.send(ERROR, USERNAME_TAKEN)
                    return
                register_public_key(username, pem)
                with peer.lock:
                    peer.send(LOGIN_OK)
                    active_users[username] = peer
                    active_public_keys[username] = pem
                    admitted = True
        else:
            peer.send(ERROR, INVALID_LOGIN)
            return
        log.info("%s logged in", username)
        client_socket.settimeout(None)
        while True:
            command, args = peer.read()
            log.info("%s: %s", username, command)
            if command == LOGOUT:
                peer.send(OK, LOGOUT)
                break
            elif command == LIST and not args:
                with users_lock:
                    users = sorted(active_users)
                peer.send(OK, LIST, *users)
            elif command == FILES and not args:
                files = sorted(p.name for p in Path(STORAGE_DIR).iterdir()
                               if p.is_file() and not p.name.startswith(".") and not p.name.endswith(".enc"))
                peer.send(OK, FILES, *files)
            elif command == GET_PUBLIC_KEY and len(args) == 1:
                with users_lock:
                    pem = active_public_keys.get(args[0])
                if pem is None:
                    peer.send(ERROR, USER_NOT_FOUND)
                else:
                    peer.send(OK, GET_PUBLIC_KEY, args[0], base64.b64encode(pem.encode()).decode())
            elif command == REGISTER_KEY and len(args) == 1:
                try:
                    pem = valid_key(base64.b64decode(args[0], validate=True).decode())
                    register_public_key(username, pem)
                    with users_lock:
                        active_public_keys[username] = pem
                    peer.send(OK, REGISTER_KEY)
                except ValueError:
                    peer.send(ERROR, INVALID_KEY)
            elif command == MSG and len(args) == 2:
                with users_lock:
                    target = active_users.get(args[0])
                if target is None:
                    peer.send(ERROR, USER_NOT_FOUND)
                else:
                    try:
                        target.send(MSG, username, args[1])
                        peer.send(OK, MSG)
                    except OSError:
                        peer.send(ERROR, USER_NOT_FOUND)
            elif command == BROADCAST and len(args) == 1:
                with users_lock:
                    targets = [target for name, target in active_users.items() if name != username]
                for target in targets:
                    try:
                        target.send(BROADCAST, username, args[0])
                    except OSError:
                        log.warning("Broadcast recipient disconnected")
                peer.send(OK, BROADCAST)
            elif command == UPLOAD and len(args) in (2, 3):
                try:
                    filename = safe_filename(args[0])
                    size = int(args[1])
                    if size < 0 or size > 2 * 1024**3:
                        raise ValueError("Invalid file size")
                except ValueError:
                    peer.send(ERROR, INVALID_COMMAND)
                    continue
                path = Path(STORAGE_DIR) / filename
                temp = None
                try:
                    with tempfile.NamedTemporaryFile(dir=STORAGE_DIR, prefix=".upload-", delete=False) as file:
                        temp = Path(file.name)
                        peer.send(READY)
                        remaining = size
                        while remaining:
                            chunk = receive_chunk(client_socket, min(FILE_CHUNK_SIZE, remaining))
                            if not chunk:
                                raise EOFError("Upload interrupted")
                            file.write(chunk)
                            remaining -= len(chunk)
                    digest = calculate_sha256(temp)
                    if len(args) == 3 and digest.lower() != args[2].lower():
                        peer.send(ERROR, INTEGRITY_ERROR)
                        log.warning("SHA-256 mismatch: %s", filename)
                    else:
                        os.replace(temp, path)
                        peer.send(OK, UPLOAD)
                        log.info("Stored %s (%s bytes); SHA-256 %s", filename, size, digest)
                finally:
                    if temp is not None:
                        temp.unlink(missing_ok=True)
            elif command == DOWNLOAD and len(args) in (1, 2):
                try:
                    path = Path(STORAGE_DIR) / safe_filename(args[0])
                except ValueError:
                    peer.send(ERROR, INVALID_COMMAND)
                    continue
                if not path.is_file():
                    peer.send(ERROR, FILE_NOT_FOUND)
                    continue
                with peer.lock:
                    # Use one open snapshot so concurrent uploads cannot change the transmitted bytes.
                    with open(path, "rb") as file:
                        import hashlib
                        size = os.fstat(file.fileno()).st_size
                        digest = hashlib.sha256()
                        for chunk in iter(lambda: file.read(1024 * 1024), b""):
                            digest.update(chunk)
                        file.seek(0)
                        extra = (digest.hexdigest(),) if len(args) == 2 and args[1] == "SHA256" else ()
                        peer.send(OK, DOWNLOAD, size, *extra)
                        ready, ready_args = peer.read()
                        if ready != READY or ready_args:
                            raise ValueError("Expected download READY")
                        for chunk in iter(lambda: file.read(FILE_CHUNK_SIZE), b""):
                            client_socket.sendall(chunk)
                log.info("Downloaded %s to %s", path.name, username)
            elif command == SEND and len(args) in (2, 3, 4):
                target_name = args[0]
                try:
                    filename = safe_filename(args[1])
                    display = safe_filename(args[3]) if len(args) == 4 else filename
                except ValueError:
                    peer.send(ERROR, INVALID_COMMAND)
                    continue
                digest = args[2] if len(args) >= 3 else ""
                path = Path(STORAGE_DIR) / filename
                with users_lock:
                    target = active_users.get(target_name)
                if target is None:
                    peer.send(ERROR, USER_NOT_FOUND)
                elif not path.is_file():
                    peer.send(ERROR, FILE_NOT_FOUND)
                else:
                    transfer = (path, path.stat().st_size, display, digest)
                    try:
                        with target.lock:
                            with sends_lock:
                                pending_sends.setdefault(target_name, []).append(transfer)
                            target.send(SEND, username, display, transfer[1], digest)
                        peer.send(OK, SEND)
                        log.info("Queued %s for %s", display, target_name)
                    except OSError:
                        peer.send(ERROR, USER_NOT_FOUND)
            elif command == READY and (not args or args == [SEND]):
                with sends_lock:
                    transfers = pending_sends.get(username, [])
                    transfer = transfers.pop(0) if transfers else None
                if transfer is None:
                    peer.send(ERROR, INVALID_COMMAND)
                    continue
                path, size, display, digest = transfer
                with peer.lock:
                    if args:
                        peer.send(OK, SEND, size)
                    peer.send_file(path, size)
                log.info("Relayed %s to %s", display, username)
            else:
                peer.send(ERROR, INVALID_COMMAND)
    except (EOFError, OSError, ssl.SSLError, ValueError) as exc:
        log.info("Connection ended (%s): %s", client_address, exc)
    except Exception:
        log.exception("Unexpected client handler error")
    finally:
        if admitted:
            with users_lock:
                if active_users.get(username) is peer:
                    active_users.pop(username, None)
                    active_public_keys.pop(username, None)
                    with sends_lock:
                        pending_sends.pop(username, None)
        clear_socket_buffer(client_socket)
        peer.close()
        log.info("Connection closed: %s", client_address)


class ServerRuntime:
    def __init__(self, host=HOST, port=PORT):
        self.host, self.port = host, port
        self.listener = None
        self.stopping = threading.Event()
        self.lock = threading.Lock()
        self.connections = set()
        self.workers = set()
        self.thread = None

    def start(self):
        context = create_server_ssl_context()
        Path(STORAGE_DIR).mkdir(parents=True, exist_ok=True)
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((self.host, self.port))
            listener.listen()
            listener.settimeout(0.5)
        except Exception:
            listener.close()
            raise
        self.listener = listener
        self.port = listener.getsockname()[1]
        self.thread = threading.Thread(target=self._accept, args=(context,), daemon=True)
        self.thread.start()
        log.info("TLS server listening on %s:%s", self.host, self.port)

    def _accept(self, context):
        while not self.stopping.is_set():
            try:
                raw, address = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self.lock:
                if self.stopping.is_set():
                    raw.close()
                    break
                self.connections.add(raw)
                worker = threading.Thread(target=self._serve, args=(raw, address, context), daemon=True)
                self.workers.add(worker)
                worker.start()

    def _serve(self, raw, address, context):
        sock = raw
        try:
            raw.settimeout(10)
            with self.lock:
                if self.stopping.is_set():
                    return
                sock = context.wrap_socket(raw, server_side=True, do_handshake_on_connect=False)
                self.connections.discard(raw)
                self.connections.add(sock)
            sock.do_handshake()
            handle_client(sock, address)
        except (OSError, ssl.SSLError) as exc:
            log.warning("TLS connection failed: %s", exc)
        finally:
            sock.close()
            raw.close()
            with self.lock:
                self.connections.discard(raw)
                self.connections.discard(sock)
                self.workers.discard(threading.current_thread())

    def stop(self):
        self.stopping.set()
        if self.listener:
            self.listener.close()
        with self.lock:
            connections = list(self.connections)
            workers = list(self.workers)
        for sock in connections:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()
        if self.thread:
            self.thread.join(timeout=2)
        for worker in workers:
            worker.join(timeout=2)
        log.info("Server stopped")


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s", datefmt="%H:%M:%S")
    runtime = ServerRuntime()
    try:
        runtime.start()
        runtime.thread.join()
    except KeyboardInterrupt:
        pass
    finally:
        runtime.stop()


if __name__ == "__main__":
    main()
