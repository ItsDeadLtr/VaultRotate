import os

import pytest

from pydantic import SecretStr

from vaultrotate.security.recovery_crypto import (
    RecoveryCryptoError,
    derive_recovery_key,
    encrypt_recovery,
    decrypt_recovery,
    MAX_PASSWORD_BYTES,
)


KEY = bytes(range(32))

TASK_ID = "dummy-rotation-task"
ACCOUNT_ID = "dummy-account"

PASSWORD = "Dummy-Recovery-Pass!2026"


def encrypted():
    return encrypt_recovery(
        KEY,
        TASK_ID,
        ACCOUNT_ID,
        PASSWORD,
    )


def test_key_length():
    result = derive_recovery_key(KEY)

    assert len(result) == 32


def test_key_separation():
    assert derive_recovery_key(KEY) != KEY


def test_key_derivation_deterministic():
    assert (
        derive_recovery_key(KEY)
        == derive_recovery_key(KEY)
    )


def test_different_keys():
    assert (
        derive_recovery_key(KEY)
        != derive_recovery_key(os.urandom(32))
    )


@pytest.mark.parametrize(
    "key",
    [
        b"",
        b"x" * 16,
        b"x" * 64,
        "invalid",
        None,
    ],
)
def test_invalid_key(key):
    with pytest.raises(RecoveryCryptoError):
        derive_recovery_key(key)


def test_encrypt_decrypt():
    record = decrypt_recovery(
        KEY,
        TASK_ID,
        ACCOUNT_ID,
        encrypted(),
    )

    assert (
        record.replacement_password.get_secret_value()
        == PASSWORD
    )

    assert record.task_id == TASK_ID
    assert record.account_id == ACCOUNT_ID


def test_ciphertext_hides_password():
    assert PASSWORD.encode() not in encrypted()


def test_random_nonce():
    assert encrypted() != encrypted()


def test_wrong_key():
    with pytest.raises(RecoveryCryptoError):
        decrypt_recovery(
            os.urandom(32),
            TASK_ID,
            ACCOUNT_ID,
            encrypted(),
        )


def test_wrong_account_id():
    with pytest.raises(RecoveryCryptoError):
        decrypt_recovery(
            KEY,
            TASK_ID,
            "different-account",
            encrypted(),
        )


def test_wrong_task_id():
    with pytest.raises(RecoveryCryptoError):
        decrypt_recovery(
            KEY,
            "different-task",
            ACCOUNT_ID,
            encrypted(),
        )


def test_modified_ciphertext():
    data = bytearray(encrypted())

    data[-1] ^= 1

    with pytest.raises(RecoveryCryptoError):
        decrypt_recovery(
            KEY,
            TASK_ID,
            ACCOUNT_ID,
            bytes(data),
        )


def test_modified_nonce():
    data = bytearray(encrypted())

    data[1] ^= 1

    with pytest.raises(RecoveryCryptoError):
        decrypt_recovery(
            KEY,
            TASK_ID,
            ACCOUNT_ID,
            bytes(data),
        )


def test_unsupported_version():
    data = bytearray(encrypted())

    data[0] = 255

    with pytest.raises(RecoveryCryptoError):
        decrypt_recovery(
            KEY,
            TASK_ID,
            ACCOUNT_ID,
            bytes(data),
        )


def test_truncated_record():
    with pytest.raises(RecoveryCryptoError):
        decrypt_recovery(
            KEY,
            TASK_ID,
            ACCOUNT_ID,
            encrypted()[:10],
        )


@pytest.mark.parametrize(
    "password",
    ["", None, 12345],
)
def test_invalid_password(password):
    with pytest.raises(RecoveryCryptoError):
        encrypt_recovery(
            KEY,
            TASK_ID,
            ACCOUNT_ID,
            password,
        )


def test_oversized_password():
    with pytest.raises(RecoveryCryptoError):
        encrypt_recovery(
            KEY,
            TASK_ID,
            ACCOUNT_ID,
            "x" * (MAX_PASSWORD_BYTES + 1),
        )


@pytest.mark.parametrize(
    "identifier",
    ["", " ", None, "x" * 257],
)
def test_invalid_task_id(identifier):
    with pytest.raises(RecoveryCryptoError):
        encrypt_recovery(
            KEY,
            identifier,
            ACCOUNT_ID,
            PASSWORD,
        )


def test_secretstr_password():
    data = encrypt_recovery(
        KEY,
        TASK_ID,
        ACCOUNT_ID,
        SecretStr(PASSWORD),
    )

    record = decrypt_recovery(
        KEY,
        TASK_ID,
        ACCOUNT_ID,
        data,
    )

    assert (
        record.replacement_password.get_secret_value()
        == PASSWORD
    )


def test_password_not_exposed_in_repr():
    record = decrypt_recovery(
        KEY,
        TASK_ID,
        ACCOUNT_ID,
        encrypted(),
    )

    assert PASSWORD not in repr(record)


def test_unicode_password():
    password = "Dummy-Pässwörd-日本語"

    data = encrypt_recovery(
        KEY,
        TASK_ID,
        ACCOUNT_ID,
        password,
    )

    record = decrypt_recovery(
        KEY,
        TASK_ID,
        ACCOUNT_ID,
        data,
    )

    assert (
        record.replacement_password.get_secret_value()
        == password
    )


def test_whitespace_preserved():
    password = "  Dummy Password!  "

    data = encrypt_recovery(
        KEY,
        TASK_ID,
        ACCOUNT_ID,
        password,
    )

    record = decrypt_recovery(
        KEY,
        TASK_ID,
        ACCOUNT_ID,
        data,
    )

    assert (
        record.replacement_password.get_secret_value()
        == password
    )
