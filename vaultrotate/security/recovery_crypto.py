import json
import os

from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from pydantic import SecretStr


VERSION = 1
NONCE_SIZE = 12
KEY_SIZE = 32
MAX_PASSWORD_BYTES = 16384

KEY_CONTEXT = b"VaultRotate:recovery-key:v1"
RECORD_CONTEXT = "VaultRotate:recovery-record"


class RecoveryCryptoError(ValueError):
    pass


@dataclass(frozen=True)
class RecoveryRecord:
    task_id: str
    account_id: str

    replacement_password: SecretStr = field(
        repr=False
    )


def derive_recovery_key(vault_key: bytes) -> bytes:
    if not isinstance(vault_key, bytes):
        raise RecoveryCryptoError(
            "Invalid vault encryption key."
        )

    if len(vault_key) != KEY_SIZE:
        raise RecoveryCryptoError(
            "Invalid vault encryption key length."
        )

    return HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=None,
        info=KEY_CONTEXT,
    ).derive(vault_key)


def validate_identifier(value):
    if not isinstance(value, str):
        raise RecoveryCryptoError(
            "Invalid record identifier."
        )

    if not value.strip():
        raise RecoveryCryptoError(
            "Record identifier is required."
        )

    if len(value) > 256:
        raise RecoveryCryptoError(
            "Record identifier is too long."
        )


def build_aad(task_id, account_id):
    validate_identifier(task_id)
    validate_identifier(account_id)

    return json.dumps(
        [
            RECORD_CONTEXT,
            VERSION,
            task_id,
            account_id,
        ],
        ensure_ascii=True,
        separators=(",", ":"),
    ).encode("utf-8")


def encrypt_recovery(
    vault_key,
    task_id,
    account_id,
    replacement_password,
):
    aad = build_aad(task_id, account_id)

    if isinstance(replacement_password, SecretStr):
        replacement_password = (
            replacement_password.get_secret_value()
        )

    if not isinstance(replacement_password, str):
        raise RecoveryCryptoError(
            "Invalid replacement password."
        )

    if not replacement_password:
        raise RecoveryCryptoError(
            "Replacement password is required."
        )

    try:
        plaintext = replacement_password.encode(
            "utf-8"
        )
    except UnicodeError:
        raise RecoveryCryptoError(
            "Invalid password encoding."
        ) from None

    if len(plaintext) > MAX_PASSWORD_BYTES:
        raise RecoveryCryptoError(
            "Replacement password exceeds size limit."
        )

    key = derive_recovery_key(vault_key)
    nonce = os.urandom(NONCE_SIZE)

    try:
        ciphertext = AESGCM(key).encrypt(
            nonce,
            plaintext,
            aad,
        )

        return (
            bytes([VERSION])
            + nonce
            + ciphertext
        )

    finally:
        del plaintext
        del key


def decrypt_recovery(
    vault_key,
    task_id,
    account_id,
    encrypted_data,
):
    aad = build_aad(task_id, account_id)

    if not isinstance(encrypted_data, bytes):
        raise RecoveryCryptoError(
            "Invalid encrypted recovery record."
        )

    minimum_size = 1 + NONCE_SIZE + 16 + 1

    maximum_size = (
        1
        + NONCE_SIZE
        + 16
        + MAX_PASSWORD_BYTES
    )

    if not (
        minimum_size
        <= len(encrypted_data)
        <= maximum_size
    ):
        raise RecoveryCryptoError(
            "Invalid recovery record size."
        )

    if encrypted_data[0] != VERSION:
        raise RecoveryCryptoError(
            "Unsupported recovery record version."
        )

    key = derive_recovery_key(vault_key)

    nonce = encrypted_data[
        1:1 + NONCE_SIZE
    ]

    ciphertext = encrypted_data[
        1 + NONCE_SIZE:
    ]

    plaintext = None

    try:
        plaintext = AESGCM(key).decrypt(
            nonce,
            ciphertext,
            aad,
        )

        password = plaintext.decode("utf-8")

        return RecoveryRecord(
            task_id=task_id,
            account_id=account_id,
            replacement_password=SecretStr(
                password
            ),
        )

    except (InvalidTag, UnicodeError):
        raise RecoveryCryptoError(
            "Recovery record authentication failed."
        ) from None

    finally:
        del plaintext
        del key
