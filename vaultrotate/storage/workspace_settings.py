"""Encrypted per-vault workspace preferences."""
import json
import sqlite3
from contextlib import closing

from vaultrotate.security.encryption import encrypt, decrypt

OPTIONS = (1, 3, 5, 10, 15, 30)
DEFAULT_TIMEOUT = 5
KEY = "workspace_settings"
AAD = b"VaultRotate:workspace-settings:v1"


def read_settings(connection, key):
    row = connection.execute("SELECT value FROM metadata WHERE name = ?", (KEY,)).fetchone()
    if row is None:
        return DEFAULT_TIMEOUT
    value = json.loads(decrypt(row[0], key, AAD))
    if not isinstance(value, dict) or set(value) != {"timeout_minutes"}:
        raise ValueError("Invalid workspace settings.")
    timeout = value["timeout_minutes"]
    if type(timeout) is not int or timeout not in OPTIONS:
        raise ValueError("Invalid vault lock timeout.")
    return timeout


def load_timeout(vault):
    with vault._session_lock:
        if not vault.is_unlocked:
            raise PermissionError("Vault locked.")
        with closing(sqlite3.connect(vault.path)) as connection:
            return read_settings(connection, vault._key)


def save_timeout(vault, timeout, *, epoch):
    if type(timeout) is not int or timeout not in OPTIONS:
        raise ValueError("Invalid vault lock timeout.")
    with vault._session_lock:
        if not vault.is_current_session(epoch):
            raise PermissionError("Vault session ended.")
        with closing(sqlite3.connect(vault.path)) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            read_settings(connection, vault._key)
            cipher = encrypt(json.dumps({"timeout_minutes": timeout}).encode(), vault._key, AAD)
            connection.execute(
                "INSERT INTO metadata(name, value) VALUES(?, ?) "
                "ON CONFLICT(name) DO UPDATE SET value=excluded.value", (KEY, cipher))
