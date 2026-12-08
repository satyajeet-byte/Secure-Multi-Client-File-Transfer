import os
import ssl
import hashlib
import hmac
import base64
from shared.paths import CERTIFICATE, PRIVATE_KEY

TLS_MINIMUM_VERSION = ssl.TLSVersion.TLSv1_2

DEFAULT_CERTIFICATE = str(CERTIFICATE)
DEFAULT_PRIVATE_KEY = str(PRIVATE_KEY)


# Creates a configured TLS server SSLContext with loaded certificate and private key.
def create_server_ssl_context(certificate_path=DEFAULT_CERTIFICATE, private_key_path=DEFAULT_PRIVATE_KEY):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = TLS_MINIMUM_VERSION
    context.load_cert_chain(certfile=certificate_path, keyfile=private_key_path)
    return context


# Creates a configured TLS client SSLContext that verifies the server against a CA certificate.
def create_client_ssl_context(certificate_path=DEFAULT_CERTIFICATE):
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=certificate_path)
    context.minimum_version = TLS_MINIMUM_VERSION
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    return context


# Wraps a listening server socket with TLS for incoming client handshakes.
def wrap_server_socket(server_socket, ssl_context):
    return ssl_context.wrap_socket(server_socket, server_side=True)


# Wraps a client socket with TLS and validates against the target server hostname.
def wrap_client_socket(client_socket, ssl_context, server_hostname="localhost"):
    return ssl_context.wrap_socket(client_socket, server_hostname=server_hostname)


PASSWORD_HASH_NAME = "pbkdf2_sha256"
PASSWORD_HASH_ITERATIONS = 600_000
PASSWORD_SALT_SIZE = 16
PASSWORD_HASH_SIZE = 32


# Derives a PBKDF2-HMAC-SHA256 hash from a plaintext password and returns a formatted string.
def hash_password(password):
    if not isinstance(password, str): raise TypeError("Password must be a string.")
    if not password: raise ValueError("Password cannot be empty.")

    salt = os.urandom(PASSWORD_SALT_SIZE)
    derived_key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PASSWORD_HASH_ITERATIONS, dklen=PASSWORD_HASH_SIZE)
    salt_encoded = base64.b64encode(salt).decode("ascii")
    hash_encoded = base64.b64encode(derived_key).decode("ascii")
    return f"{PASSWORD_HASH_NAME}${PASSWORD_HASH_ITERATIONS}${salt_encoded}${hash_encoded}"


# Verifies whether a candidate plaintext password matches a stored PBKDF2 formatted hash.
def verify_password(password, stored_hash):
    if not isinstance(password, str): return False
    if not isinstance(stored_hash, str): return False

    try:
        algorithm, iterations, salt_encoded, hash_encoded = stored_hash.split("$")
        if algorithm != PASSWORD_HASH_NAME: return False

        iterations = int(iterations)
        if iterations <= 0: return False

        salt = base64.b64decode(salt_encoded, validate=True)
        expected_hash = base64.b64decode(hash_encoded, validate=True)
        actual_hash = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, dklen=len(expected_hash))

        return hmac.compare_digest(actual_hash, expected_hash)
    except (ValueError, TypeError):
        return False


# Validates that a username consists of 3 to 32 alphanumeric, hyphen, or underscore ASCII characters.
def validate_username(username):
    if not isinstance(username, str): return False
    if not 3 <= len(username) <= 32: return False
    return all(character.isascii() and (character.isalnum() or character in "_-") for character in username)


# Validates that a password string meets the minimum length requirement of 8 characters.
def validate_password(password):
    if not isinstance(password, str): return False
    return len(password) >= 8
