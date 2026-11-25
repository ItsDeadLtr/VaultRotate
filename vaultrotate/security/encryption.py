import secrets

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


SALT_SIZE = 32
KEY_SIZE = 32
NONCE_SIZE = 12


def generate_salt() -> bytes:
    return secrets.token_bytes(SALT_SIZE)


def derive_key(password: str, salt: bytes) -> bytes:
    if not password:
        raise ValueError("Master password cannot be empty.")

    if len(salt) != SALT_SIZE:
        raise ValueError("Invalid salt length.")

    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=3,
        memory_cost=65536,
        parallelism=4,
        hash_len=KEY_SIZE,
        type=Type.ID,
    )


def encrypt(
    data: bytes,
    key: bytes,
    aad: bytes = b"",
) -> bytes:
    nonce = secrets.token_bytes(NONCE_SIZE)
    ciphertext = AESGCM(key).encrypt(nonce, data, aad)
    return nonce + ciphertext


def decrypt(
    encrypted_data: bytes,
    key: bytes,
    aad: bytes = b"",
) -> bytes:
    if len(encrypted_data) < NONCE_SIZE + 16:
        raise ValueError("Invalid encrypted data.")

    nonce = encrypted_data[:NONCE_SIZE]
    ciphertext = encrypted_data[NONCE_SIZE:]

    return AESGCM(key).decrypt(nonce, ciphertext, aad)
