"""User-performed website changes, with durable encrypted staging.

This service does not navigate, authenticate or submit anything to a website.
It deliberately uses a separate journal from the reviewed automation pipeline.
"""
import hashlib
import json
import re
import sqlite3
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from uuid import uuid4

from pydantic import SecretStr

from vaultrotate.core.models import Credential
from vaultrotate.security.encryption import decrypt, encrypt
from vaultrotate.security.password_generator import generate_password
from vaultrotate.storage.credential_guard import (
    ProtectionReason, inspect_protection, require_mutation_allowed, table_exists,
)
from vaultrotate.storage.credentials import CredentialStore


class ManualRotationError(RuntimeError):
    pass


@dataclass(frozen=True)
class ManualTask:
    account_id: str
    created_at: str


@dataclass(frozen=True)
class ManualEvent:
    account_id: str
    outcome: str
    timestamp: str


def _now():
    return datetime.now(timezone.utc).isoformat()


def _aad(kind, identifier):
    return f"VaultRotate:manual-rotation:{kind}:v1:{identifier}".encode()


def _encrypt(key, kind, identifier, value):
    return encrypt(json.dumps(value, separators=(",", ":")).encode(), key, _aad(kind, identifier))


def _decrypt(key, kind, identifier, value):
    try:
        data = json.loads(decrypt(value, key, _aad(kind, identifier)))
        if not isinstance(data, dict):
            raise ValueError
        return data
    except Exception:
        raise ManualRotationError("Manual rotation record authentication failed.") from None


def _validate_time(value):
    if not isinstance(value, str) or datetime.fromisoformat(value).tzinfo is None:
        raise ManualRotationError("Invalid manual rotation timestamp.")


def _credential_row(connection, account_id):
    row = connection.execute(
        "SELECT encrypted_data FROM credentials WHERE id = ?", (account_id,)
    ).fetchone()
    if row is None:
        raise ManualRotationError("Account no longer exists.")
    return row[0]


def _fingerprint(ciphertext):
    return hashlib.sha256(ciphertext).hexdigest()


def _pending_record(connection, key, account_id, ciphertext):
    data = _decrypt(key, "pending", account_id, ciphertext)
    if (
        set(data) != {"account_id", "created_at", "fingerprint", "password"}
        or data["account_id"] != account_id
        or not isinstance(data["fingerprint"], str)
        or not re.fullmatch(r"[a-f0-9]{64}", data["fingerprint"])
        or not isinstance(data["password"], str)
        or not 1 <= len(data["password"].encode("utf-8")) <= 4096
    ):
        raise ManualRotationError("Invalid manual rotation record.")
    _validate_time(data["created_at"])
    if data["fingerprint"] != _fingerprint(_credential_row(connection, account_id)):
        raise ManualRotationError("Account changed since staging; preserve the recovery record.")
    protection = inspect_protection(connection, account_id)
    if any(reason != ProtectionReason.MANUAL_ROTATION for reason in protection.reasons):
        raise ManualRotationError("Conflicting protected rotation; preserve the recovery record.")
    return data


def _history_record(key, event_id, ciphertext):
    data = _decrypt(key, "history", event_id, ciphertext)
    if (
        set(data) != {"account_id", "outcome", "timestamp"}
        or not isinstance(data["account_id"], str)
        or not data["account_id"]
        or data["outcome"] not in {"Replacement confirmed", "Different password confirmed", "Original confirmed; cancelled"}
    ):
        raise ManualRotationError("Invalid manual rotation history.")
    _validate_time(data["timestamp"])
    return ManualEvent(**data)


def verify_manual_rotation_integrity(connection, key):
    """Authenticate pending and history rows in a read-only backup snapshot."""
    count = 0
    if table_exists(connection, "manual_rotation_pending"):
        for account_id, ciphertext in connection.execute(
            "SELECT account_id, encrypted_data FROM manual_rotation_pending"
        ):
            _pending_record(connection, key, account_id, ciphertext)
            count += 1
    if table_exists(connection, "manual_rotation_history"):
        for event_id, ciphertext in connection.execute(
            "SELECT id, encrypted_data FROM manual_rotation_history"
        ):
            _history_record(key, event_id, ciphertext)
    return count


def has_pending_manual_rotation(connection):
    return table_exists(connection, "manual_rotation_pending") and bool(
        connection.execute("SELECT 1 FROM manual_rotation_pending LIMIT 1").fetchone()
    )


class ManualRotationStore:
    def __init__(self, vault):
        self.vault = vault

    @contextmanager
    def _transaction(self, write=False, epoch=None):
        with self.vault._session_lock:
            if not self.vault.is_unlocked or (
                epoch is not None and not self.vault.is_current_session(epoch)
            ):
                raise PermissionError("The vault session is no longer unlocked.")
            with closing(sqlite3.connect(self.vault.path)) as connection, connection:
                connection.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                yield connection, self.vault._key

    def initialize(self):
        with self._transaction(write=True) as (connection, _):
            connection.execute("""CREATE TABLE IF NOT EXISTS manual_rotation_pending (
                account_id TEXT PRIMARY KEY, encrypted_data BLOB NOT NULL
            )""")
            connection.execute("""CREATE TABLE IF NOT EXISTS manual_rotation_history (
                id TEXT PRIMARY KEY, encrypted_data BLOB NOT NULL
            )""")

    def list_pending(self):
        with self._transaction() as (connection, key):
            return tuple(ManualTask(account_id, _pending_record(
                connection, key, account_id, ciphertext)["created_at"])
                for account_id, ciphertext in connection.execute(
                    "SELECT account_id, encrypted_data FROM manual_rotation_pending"))

    def history(self):
        with self._transaction() as (connection, key):
            return tuple(sorted((_history_record(key, event_id, ciphertext)
                for event_id, ciphertext in connection.execute(
                    "SELECT id, encrypted_data FROM manual_rotation_history")),
                key=lambda item: item.timestamp, reverse=True))

    def stage(self, account_id, length=32, *, epoch, custom_password=None):
        if type(epoch) is not int:
            raise PermissionError("A current session is required.")
        with self._transaction(write=True, epoch=epoch) as (connection, key):
            require_mutation_allowed(connection, account_id)
            original = _credential_row(connection, account_id)
            store = CredentialStore(self.vault)
            credential = Credential.model_validate_json(decrypt(original, key, store._aad(account_id)))
            if credential.id != account_id:
                raise ManualRotationError("Credential identity mismatch.")
            if custom_password is None:
                password = generate_password(length)
            elif isinstance(custom_password, SecretStr):
                password = custom_password.get_secret_value()
                if not 1 <= len(password.encode("utf-8")) <= 4096:
                    raise ManualRotationError("Invalid custom password length.")
            else:
                raise ManualRotationError("Invalid custom password.")
            if password == credential.password.get_secret_value():
                raise ManualRotationError("Replacement must differ from the original.")
            created_at = _now()
            data = {"account_id": account_id, "created_at": created_at,
                    "fingerprint": _fingerprint(original), "password": password}
            connection.execute("INSERT INTO manual_rotation_pending VALUES (?, ?)",
                               (account_id, _encrypt(key, "pending", account_id, data)))
            return ManualTask(account_id, created_at)

    def _get(self, connection, key, account_id):
        row = connection.execute(
            "SELECT encrypted_data FROM manual_rotation_pending WHERE account_id = ?", (account_id,)
        ).fetchone()
        if row is None:
            raise ManualRotationError("No staged password for this account.")
        return _pending_record(connection, key, account_id, row[0])

    def replacement(self, account_id, *, epoch):
        if type(epoch) is not int:
            raise PermissionError("A current session is required.")
        with self._transaction(epoch=epoch) as (connection, key):
            return SecretStr(self._get(connection, key, account_id)["password"])

    def resolve(self, account_id, *, outcome, confirmed=False, actual_password=None, epoch):
        if type(epoch) is not int:
            raise PermissionError("A current session is required.")
        if confirmed is not True or outcome not in {"replacement", "original", "different"}:
            raise ManualRotationError("An explicitly verified password outcome is required.")
        if outcome == "different":
            if not isinstance(actual_password, SecretStr) or not actual_password.get_secret_value():
                raise ManualRotationError("Enter the confirmed website password.")
            if len(actual_password.get_secret_value().encode("utf-8")) > 4096:
                raise ManualRotationError("Password exceeds the supported size.")
        elif actual_password is not None:
            raise ManualRotationError("Unexpected password.")
        with self._transaction(write=True, epoch=epoch) as (connection, key):
            data = self._get(connection, key, account_id)
            original = _credential_row(connection, account_id)
            store = CredentialStore(self.vault)
            credential = Credential.model_validate_json(decrypt(original, key, store._aad(account_id)))
            if credential.id != account_id:
                raise ManualRotationError("Credential identity mismatch.")
            if outcome != "original":
                password = SecretStr(data["password"]) if outcome == "replacement" else actual_password
                updated = credential.model_copy(update={"password": password, "updated_at": datetime.now(timezone.utc)})
                encrypted = encrypt(store._serialize(updated), key, store._aad(account_id))
                cursor = connection.execute(
                    "UPDATE credentials SET encrypted_data = ? WHERE id = ? AND encrypted_data = ?",
                    (encrypted, account_id, original),
                )
                if cursor.rowcount != 1:
                    raise ManualRotationError("Account changed; recovery record preserved.")
            event = ManualEvent(account_id, {
                "replacement": "Replacement confirmed",
                "different": "Different password confirmed",
                "original": "Original confirmed; cancelled",
            }[outcome], _now())
            event_id = str(uuid4())
            connection.execute("INSERT INTO manual_rotation_history VALUES (?, ?)",
                (event_id, _encrypt(key, "history", event_id, event.__dict__)))
            connection.execute("DELETE FROM manual_rotation_pending WHERE account_id = ?", (account_id,))
            return event
