import os
import json
import base64
import secrets
import hmac
import hashlib
import threading

from shared.security import (
    hash_password,
    verify_password,
    validate_username,
    validate_password,
)

USER_DATABASE = os.path.join(os.path.dirname(__file__), "users.json")
DATABASE_LOCK = threading.Lock()
CHALLENGE_SIZE = 32


# Loads the user database dictionary from disk or returns an empty dictionary if missing.
def load_users():
    if not os.path.isfile(USER_DATABASE): return {}
    with open(USER_DATABASE, "r", encoding="utf-8") as file:
        users = json.load(file)
    if not isinstance(users, dict): raise ValueError("Invalid user database format.")
    return users


# Atomically saves the user database to disk using an intermediate temporary file.
def save_users(users):
    directory = os.path.dirname(USER_DATABASE)
    os.makedirs(directory, exist_ok=True)
    temporary_path = USER_DATABASE + ".tmp"
    with open(temporary_path, "w", encoding="utf-8") as file:
        json.dump(users, file, indent=4)
    os.replace(temporary_path, USER_DATABASE)


# Validates credentials and registers a new user with a hashed password in the database.
def register_user(username, password):
    if not validate_username(username): raise ValueError("Invalid username.")
    if not validate_password(password): raise ValueError("Password must contain at least 8 characters.")

    with DATABASE_LOCK:
        users = load_users()
        if username in users: return False
        users[username] = {"password_hash": hash_password(password), "public_key": None}
        save_users(users)
    return True


# Checks whether a given username exists in the user database.
def user_exists(username):
    with DATABASE_LOCK:
        users = load_users()
        return username in users


# Retrieves the stored PBKDF2 password hash for the specified username if it exists.
def get_password_hash(username):
    with DATABASE_LOCK:
        users = load_users()
        user = users.get(username)
        if user is None: return None
        return user.get("password_hash")


# Verifies a plaintext password directly against the user's stored password hash.
def authenticate_password(username, password):
    stored_hash = get_password_hash(username)
    if stored_hash is None: return False
    return verify_password(password, stored_hash)


# Generates a cryptographically secure random challenge nonce.
def generate_challenge():
    return secrets.token_bytes(CHALLENGE_SIZE)


# Extracts and decodes the PBKDF2-derived key bytes from the user's stored hash string.
def get_password_derived_key(username):
    stored_hash = get_password_hash(username)
    if stored_hash is None: return None

    try:
        algorithm, iterations, salt_encoded, key_encoded = stored_hash.split("$")
        if algorithm != "pbkdf2_sha256": return None
        derived_key = base64.b64decode(key_encoded, validate=True)
        return derived_key
    except (ValueError, TypeError):
        return None


# Computes an HMAC-SHA256 authentication proof binding username, nonce, and public key.
def create_authentication_proof(derived_key, username, nonce, public_key_pem):
    if isinstance(username, str): username = username.encode("utf-8")
    if isinstance(public_key_pem, str): public_key_pem = public_key_pem.encode("utf-8")
    message = username + b"|" + nonce + b"|" + public_key_pem
    return hmac.new(derived_key, message, hashlib.sha256).digest()


# Validates the client's authentication proof against the expected HMAC using the stored derived key.
def verify_authentication_proof(username, nonce, public_key_pem, proof):
    derived_key = get_password_derived_key(username)
    if derived_key is None: return False
    expected_proof = create_authentication_proof(derived_key, username, nonce, public_key_pem)
    return hmac.compare_digest(expected_proof, proof)


# Stores or updates a user's PEM-formatted public key in the database.
def register_public_key(username, public_key_pem):
    if isinstance(public_key_pem, bytes): public_key_pem = public_key_pem.decode("utf-8")
    if not public_key_pem.startswith("-----BEGIN PUBLIC KEY-----"):
        raise ValueError("Invalid public key format.")

    with DATABASE_LOCK:
        users = load_users()
        if username not in users: return False
        users[username]["public_key"] = public_key_pem
        save_users(users)
    return True


# Retrieves the PEM-formatted public key string registered for the specified user.
def get_public_key(username):
    with DATABASE_LOCK:
        users = load_users()
        user = users.get(username)
        if user is None: return None
        return user.get("public_key")
