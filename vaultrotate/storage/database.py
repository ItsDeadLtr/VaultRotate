import sqlite3
from contextlib import closing
from pathlib import Path

from platformdirs import user_data_dir


def get_database_path() -> Path:
    directory = Path(
        user_data_dir("VaultRotate", "DeadLtr_")
    )

    directory.mkdir(
        parents=True,
        exist_ok=True,
        mode=0o700,
    )

    return directory / "vault.db"


def initialize_database(path: Path) -> None:
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.executescript("""
            CREATE TABLE IF NOT EXISTS metadata (
                name TEXT PRIMARY KEY,
                value BLOB NOT NULL
            );

            CREATE TABLE IF NOT EXISTS credentials (
                id TEXT PRIMARY KEY,
                encrypted_data BLOB NOT NULL
            );
        """)

    path.chmod(0o600)
