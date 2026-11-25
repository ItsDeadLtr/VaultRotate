import pytest

from cryptography.exceptions import InvalidTag

from vaultrotate.security.encryption import (
    generate_salt,
    derive_key,
    encrypt,
    decrypt,
)

from vaultrotate.security.password_generator import (
    generate_password,
)


@pytest.fixture(scope="module")
def key():
    return derive_key(
        "dummy-test-master-password",
        generate_salt(),
    )


def test_encryption_roundtrip(key):
    original = b"Dummy test credential"
    encrypted = encrypt(original, key)

    assert encrypted != original
    assert decrypt(encrypted, key) == original


def test_wrong_key(key):
    encrypted = encrypt(b"Dummy credential", key)
    wrong_key = derive_key(
        "wrong-password",
        generate_salt(),
    )

    with pytest.raises(InvalidTag):
        decrypt(encrypted, wrong_key)


def test_tampered_ciphertext(key):
    encrypted = bytearray(
        encrypt(b"Dummy credential", key)
    )

    encrypted[-1] ^= 1

    with pytest.raises(InvalidTag):
        decrypt(bytes(encrypted), key)


def test_unique_ciphertext(key):
    data = b"Dummy credential"

    assert encrypt(data, key) != encrypt(data, key)


def test_password_length():
    assert len(generate_password()) == 32


def test_password_complexity():
    password = generate_password()

    assert any(c.isupper() for c in password)
    assert any(c.islower() for c in password)
    assert any(c.isdigit() for c in password)
    assert any(not c.isalnum() for c in password)


def test_unique_passwords():
    passwords = {
        generate_password()
        for _ in range(100)
    }

    assert len(passwords) == 100


def test_invalid_password_length():
    with pytest.raises(ValueError):
        generate_password(8)
