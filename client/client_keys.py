import os
from shared.paths import KEYS

from shared.crypto import (
    generate_rsa_key_pair, serialize_public_key,
    serialize_private_key, load_public_key,
    load_private_key
)

KEY_DIRECTORY = str(KEYS)


# Returns the validated directory path used for storing a user's RSA keys.
def get_key_directory(username):
    if not username: raise ValueError("Username cannot be empty.")
    if not username.isascii(): raise ValueError("Username must contain ASCII characters.")
    if not all(character.isalnum() or character in "_-" for character in username):
        raise ValueError("Invalid username.")
    return os.path.join(KEY_DIRECTORY, username)


# Returns the local filesystem path for a user's private key file.
def get_private_key_path(username):
    return os.path.join(get_key_directory(username), "private_key.pem")


# Returns the local filesystem path for a user's public key file.
def get_public_key_path(username):
    return os.path.join(get_key_directory(username), "public_key.pem")


# Generates an RSA key pair and persists both the password-encrypted private key and the public key to disk.
def generate_client_keys(username, password):
    directory = get_key_directory(username)
    os.makedirs(directory, exist_ok=True)

    private_key_path = get_private_key_path(username)
    public_key_path = get_public_key_path(username)

    if os.path.exists(private_key_path) or os.path.exists(public_key_path):
        raise FileExistsError("Client keys already exist. Load the existing keys instead of overwriting them.")

    private_key, public_key = generate_rsa_key_pair()
    private_pem = serialize_private_key(private_key, password)
    public_pem = serialize_public_key(public_key)

    with open(private_key_path, "xb") as file:
        file.write(private_pem)

    with open(public_key_path, "xb") as file:
        file.write(public_pem)

    return private_key, public_key


# Reads and decrypts the client's local RSA private key from disk using the provided password.
def load_client_private_key(username, password):
    private_key_path = get_private_key_path(username)
    if not os.path.isfile(private_key_path): raise FileNotFoundError("Client private key not found.")

    with open(private_key_path, "rb") as file:
        private_pem = file.read()

    return load_private_key(private_pem, password)


# Reads and deserializes the client's local RSA public key from disk.
def load_client_public_key(username):
    public_key_path = get_public_key_path(username)
    if not os.path.isfile(public_key_path): raise FileNotFoundError("Client public key not found.")

    with open(public_key_path, "rb") as file:
        public_pem = file.read()

    return load_public_key(public_pem)


# Reads and returns the raw PEM bytes of the client's local public key file.
def get_client_public_key_pem(username):
    public_key_path = get_public_key_path(username)
    if not os.path.isfile(public_key_path): raise FileNotFoundError("Client public key not found.")

    with open(public_key_path, "rb") as file:
        return file.read()


# Checks whether both the private and public key files exist locally for the specified user.
def client_keys_exist(username):
    return os.path.isfile(get_private_key_path(username)) and os.path.isfile(get_public_key_path(username))
