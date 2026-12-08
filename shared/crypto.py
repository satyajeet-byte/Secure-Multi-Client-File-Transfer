import os
import hashlib

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

RSA_KEY_SIZE = 2048
RSA_PUBLIC_EXPONENT = 65537

AES_KEY_SIZE = 32
AES_NONCE_SIZE = 12
AES_TAG_SIZE = 16

FILE_MAGIC = b"A2ENC001"


# Generates an RSA private and public key pair.
def generate_rsa_key_pair():
    private_key = rsa.generate_private_key(public_exponent=RSA_PUBLIC_EXPONENT, key_size=RSA_KEY_SIZE)
    public_key = private_key.public_key()
    return private_key, public_key


# Serializes an RSA public key into PEM format bytes.
def serialize_public_key(public_key):
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


# Deserializes an RSA public key from PEM bytes or a PEM string.
def load_public_key(public_key_pem):
    if isinstance(public_key_pem, str):
        public_key_pem = public_key_pem.encode("utf-8")
    return serialization.load_pem_public_key(public_key_pem)


# Serializes an RSA private key into PEM format bytes with optional password encryption.
def serialize_private_key(private_key, password=None):
    if password is None:
        encryption = serialization.NoEncryption()
    else:
        if isinstance(password, str):
            password = password.encode("utf-8")

        encryption = serialization.BestAvailableEncryption(password)

    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )


# Deserializes an RSA private key from PEM bytes or a PEM string using an optional password.
def load_private_key(private_key_pem, password=None):
    if isinstance(private_key_pem, str):
        private_key_pem = private_key_pem.encode("utf-8")

    if isinstance(password, str):
        password = password.encode("utf-8")

    return serialization.load_pem_private_key(private_key_pem, password=password)


# Encrypts an AES symmetric key using the recipient's RSA public key and OAEP padding.
def wrap_aes_key(aes_key, recipient_public_key):
    return recipient_public_key.encrypt(
        aes_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None))


# Decrypts a wrapped AES key using the recipient's RSA private key and OAEP padding.
def unwrap_aes_key(wrapped_key, recipient_private_key):
    try:
        return recipient_private_key.decrypt(
            wrapped_key, 
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(), label=None)
            )

    except Exception as exc:
        raise ValueError("Unable to decrypt the wrapped AES key.") from exc


# Generates a random 256-bit AES key.
def generate_aes_key():
    return AESGCM.generate_key(bit_length=256)


# Encrypts raw plaintext bytes using AES-256-GCM and returns the nonce and authenticated ciphertext.
def encrypt_data(plaintext, aes_key, associated_data=None):
    if not isinstance(plaintext, bytes):
        raise TypeError("Plaintext must be bytes.")

    if len(aes_key) != AES_KEY_SIZE:
        raise ValueError("AES key must be exactly 32 bytes.")

    nonce = os.urandom(AES_NONCE_SIZE)
    aes = AESGCM(aes_key)
    ciphertext = aes.encrypt(nonce, plaintext, associated_data)
    return nonce, ciphertext


# Decrypts AES-256-GCM ciphertext using the provided key and nonce, verifying integrity and authentication.
def decrypt_data(nonce, ciphertext, aes_key, associated_data=None):
    if len(aes_key) != AES_KEY_SIZE: raise ValueError("AES key must be exactly 32 bytes.")

    if len(nonce) != AES_NONCE_SIZE: raise ValueError("Invalid AES-GCM nonce length.")

    try:
        aes = AESGCM(aes_key)
        return aes.decrypt(nonce, ciphertext, associated_data)

    except InvalidTag as exc:
        raise ValueError("Integrity verification failed: ciphertext or authentication tag is invalid.") from exc


# Encrypts a text message with an ephemeral AES key and wraps the key with the recipient's RSA public key.
def encrypt_message(plaintext, recipient_public_key):
    if isinstance(plaintext, str): plaintext = plaintext.encode("utf-8")
    aes_key = generate_aes_key()
    nonce, ciphertext = encrypt_data(plaintext, aes_key)
    wrapped_key = wrap_aes_key(aes_key, recipient_public_key)
    return wrapped_key, nonce, ciphertext


# Unwraps the AES key using the RSA private key, decrypts the ciphertext, and returns the UTF-8 string.
def decrypt_message(wrapped_key, nonce, ciphertext, recipient_private_key):
    aes_key = unwrap_aes_key(wrapped_key, recipient_private_key)
    plaintext = decrypt_data(nonce, ciphertext, aes_key)
    return plaintext.decode("utf-8")


# Encrypts an entire file using a hybrid RSA/AES scheme, saves it in a custom binary format, and returns the plaintext SHA-256 hash.
def encrypt_file(input_path, output_path, recipient_public_key):
    with open(input_path, "rb") as file:
        plaintext = file.read()

    aes_key = generate_aes_key()
    nonce, ciphertext = encrypt_data(plaintext, aes_key)
    wrapped_key = wrap_aes_key(aes_key, recipient_public_key)
    wrapped_key_length = len(wrapped_key).to_bytes(4, byteorder="big")

    with open(output_path, "wb") as file:
        file.write(FILE_MAGIC)
        file.write(nonce)
        file.write(wrapped_key_length)
        file.write(wrapped_key)
        file.write(ciphertext)

    return hashlib.sha256(plaintext).hexdigest()


# Unpacks a custom encrypted binary file, decrypts its contents using the recipient's private key, and returns the plaintext SHA-256 hash.
def decrypt_file(encrypted_path, output_path, recipient_private_key):
    with open(encrypted_path, "rb") as file:
        data = file.read()

    minimum_size = (len(FILE_MAGIC) + AES_NONCE_SIZE + 4 + AES_TAG_SIZE)
    if len(data) < minimum_size: raise ValueError("Encrypted file is incomplete.")

    offset = 0
    magic = data[offset:offset + len(FILE_MAGIC)]
    offset += len(FILE_MAGIC)
    if magic != FILE_MAGIC: raise ValueError("Invalid encrypted file format.")

    nonce = data[offset:offset + AES_NONCE_SIZE]
    offset += AES_NONCE_SIZE

    wrapped_key_length = int.from_bytes(data[offset:offset + 4], byteorder="big")
    offset += 4
    if wrapped_key_length <= 0: raise ValueError("Invalid wrapped AES key length.")

    wrapped_key_end = offset + wrapped_key_length
    if wrapped_key_end > len(data): raise ValueError("Encrypted file is incomplete.")

    wrapped_key = data[offset:wrapped_key_end]
    offset = wrapped_key_end
    ciphertext = data[offset:]
    if len(ciphertext) < AES_TAG_SIZE: raise ValueError("Encrypted file has no valid GCM tag.")

    aes_key = unwrap_aes_key(wrapped_key, recipient_private_key)
    plaintext = decrypt_data(nonce, ciphertext, aes_key)

    with open(output_path, "wb") as file:
        file.write(plaintext)

    return hashlib.sha256(plaintext).hexdigest()


# Computes the hexadecimal SHA-256 checksum of a file by reading it in streaming chunks.
def calculate_sha256(file_path):
    digest = hashlib.sha256()

    with open(file_path, "rb") as file:
        while True:
            chunk = file.read(1024 * 1024)
            if not chunk: break
            digest.update(chunk)

    return digest.hexdigest()


# Compares the computed SHA-256 digest of a given file against an expected digest string.
def verify_sha256(file_path, expected_digest):
    actual_digest = calculate_sha256(file_path)
    return actual_digest.lower() == expected_digest.lower()
