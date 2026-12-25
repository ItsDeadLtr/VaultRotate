import hashlib
import hmac
import sqlite3

from contextlib import closing
from dataclasses import dataclass
from enum import Enum


class CredentialVersionError(RuntimeError):
    pass


class VersionStatus(str, Enum):

    MATCH = "Unchanged"
    CHANGED = "Credential changed"
    MISSING = "Credential missing"


@dataclass(frozen=True)
class CredentialVersion:

    account_id: str
    fingerprint: str


@dataclass(frozen=True)
class VersionComparison:

    account_id: str
    status: VersionStatus

    @property
    def matches(self):
        return self.status == VersionStatus.MATCH

    @property
    def requires_attention(self):
        return not self.matches


def fingerprint_ciphertext(encrypted_data):

    if not isinstance(encrypted_data, bytes):
        raise CredentialVersionError(
            "Invalid encrypted credential."
        )

    if len(encrypted_data) < 28:
        raise CredentialVersionError(
            "Encrypted credential is incomplete."
        )

    return hashlib.sha256(
        encrypted_data
    ).hexdigest()


def capture_version(connection, account_id):

    account_id = str(account_id)

    if not account_id.strip():
        raise CredentialVersionError(
            "Account ID is required."
        )

    row = connection.execute(
        """
        SELECT encrypted_data
        FROM credentials
        WHERE id = ?
        """,
        (account_id,),
    ).fetchone()

    if row is None:
        raise CredentialVersionError(
            "Credential not found."
        )

    return CredentialVersion(
        account_id=account_id,
        fingerprint=fingerprint_ciphertext(
            row[0]
        ),
    )


def compare_version(connection, expected):

    if not isinstance(expected, CredentialVersion):
        raise CredentialVersionError(
            "Invalid expected credential version."
        )

    row = connection.execute(
        """
        SELECT encrypted_data
        FROM credentials
        WHERE id = ?
        """,
        (expected.account_id,),
    ).fetchone()

    if row is None:

        return VersionComparison(
            account_id=expected.account_id,
            status=VersionStatus.MISSING,
        )

    current = fingerprint_ciphertext(row[0])

    matches = hmac.compare_digest(
        current,
        expected.fingerprint,
    )

    return VersionComparison(
        account_id=expected.account_id,
        status=(
            VersionStatus.MATCH
            if matches
            else VersionStatus.CHANGED
        ),
    )


def require_matching_version(
    connection,
    expected,
):

    if not connection.in_transaction:
        raise CredentialVersionError(
            "Version validation requires "
            "an active transaction."
        )

    comparison = compare_version(
        connection,
        expected,
    )

    if not comparison.matches:

        raise CredentialVersionError(
            comparison.status.value
            + ". Rotation must be reconciled."
        )

    return comparison


class CredentialVersionTracker:

    def __init__(self, vault):
        self._vault = vault

    def _require_unlocked(self):

        if not self._vault.is_unlocked:

            raise PermissionError(
                "The vault is locked."
            )

    def capture(self, account_id):

        self._require_unlocked()

        with closing(
            sqlite3.connect(self._vault.path)
        ) as connection:

            return capture_version(
                connection,
                account_id,
            )

    def compare(self, expected):

        self._require_unlocked()

        with closing(
            sqlite3.connect(self._vault.path)
        ) as connection:

            return compare_version(
                connection,
                expected,
            )
