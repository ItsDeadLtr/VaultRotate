import json
import re
import sqlite3

from dataclasses import dataclass
from datetime import datetime
from enum import Enum

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from vaultrotate.core.rotation import RotationState

from vaultrotate.security.encryption import (
    encrypt,
    decrypt,
)


VERSION = 1

KEY_CONTEXT = (
    b"VaultRotate:claim-resolution-history-key:v1"
)

RECORD_CONTEXT = (
    "VaultRotate:claim-resolution-history"
)

MAX_RECORD_BYTES = 16384


class ClaimResolutionHistoryError(RuntimeError):
    pass


class ClaimResolutionOutcome(str, Enum):

    PENDING_CANCELLED = "Pending rotation cancelled"

    PASSWORD_RECONCILED = "Password manually reconciled"

    DEFERRED_PRESERVED = "Deferred rotation preserved"

    COMPLETED_PRESERVED = "Completed rotation preserved"


EXPECTED_STATES = {

    ClaimResolutionOutcome.PENDING_CANCELLED:
        RotationState.CANCELLED,

    ClaimResolutionOutcome.PASSWORD_RECONCILED:
        RotationState.MANUALLY_RECONCILED,

    ClaimResolutionOutcome.DEFERRED_PRESERVED:
        RotationState.DEFERRED,

    ClaimResolutionOutcome.COMPLETED_PRESERVED:
        RotationState.COMPLETED,

}


@dataclass(frozen=True)
class ClaimResolutionRecord:

    execution_id: str

    task_id: str

    account_id: str

    claim_fingerprint: str

    outcome: ClaimResolutionOutcome

    resulting_state: RotationState

    resolved_at: datetime


def validate_identifier(value):

    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > 256
    ):

        raise ClaimResolutionHistoryError(
            "Invalid claim history identifier."
        )


def validate_fingerprint(value):

    if (
        not isinstance(value, str)
        or re.fullmatch(
            r"[0-9a-f]{64}",
            value,
        ) is None
    ):

        raise ClaimResolutionHistoryError(
            "Invalid claim history fingerprint."
        )


def validate_record(record):

    if type(record) is not ClaimResolutionRecord:

        raise ClaimResolutionHistoryError(
            "Invalid claim resolution record."
        )

    validate_fingerprint(record.execution_id)

    validate_identifier(record.task_id)

    validate_identifier(record.account_id)

    validate_fingerprint(
        record.claim_fingerprint
    )

    if not isinstance(
        record.outcome,
        ClaimResolutionOutcome,
    ):

        raise ClaimResolutionHistoryError(
            "Invalid claim resolution outcome."
        )

    if not isinstance(
        record.resulting_state,
        RotationState,
    ):

        raise ClaimResolutionHistoryError(
            "Invalid resulting rotation state."
        )

    if (
        record.resulting_state
        != EXPECTED_STATES[record.outcome]
    ):

        raise ClaimResolutionHistoryError(
            "Claim resolution state mismatch."
        )

    if (
        not isinstance(
            record.resolved_at,
            datetime,
        )
        or record.resolved_at.utcoffset() is None
    ):

        raise ClaimResolutionHistoryError(
            "Invalid claim resolution timestamp."
        )

    return record


def derive_history_key(vault_key):

    if (
        not isinstance(vault_key, bytes)
        or len(vault_key) != 32
    ):

        raise ClaimResolutionHistoryError(
            "Invalid vault encryption key."
        )

    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=KEY_CONTEXT,
    ).derive(vault_key)


def build_aad(
    execution_id,
    task_id,
    account_id,
):

    validate_fingerprint(execution_id)

    validate_identifier(task_id)

    validate_identifier(account_id)

    return json.dumps(
        [
            RECORD_CONTEXT,
            VERSION,
            execution_id,
            task_id,
            account_id,
        ],
        ensure_ascii=True,
        separators=(",", ":"),
    ).encode("utf-8")


def encrypt_resolution(vault_key, record):

    validate_record(record)

    payload = json.dumps(
        {
            "version": VERSION,
            "execution_id": record.execution_id,
            "task_id": record.task_id,
            "account_id": record.account_id,
            "claim_fingerprint": record.claim_fingerprint,
            "outcome": record.outcome.value,
            "resulting_state": record.resulting_state.value,
            "resolved_at": record.resolved_at.isoformat(),
        },
        ensure_ascii=True,
        separators=(",", ":"),
    ).encode("utf-8")

    encrypted_data = encrypt(
        payload,
        derive_history_key(vault_key),
        build_aad(
            record.execution_id,
            record.task_id,
            record.account_id,
        ),
    )

    if len(encrypted_data) > MAX_RECORD_BYTES:

        raise ClaimResolutionHistoryError(
            "Claim resolution record exceeds size limit."
        )

    return encrypted_data


def decrypt_resolution(
    vault_key,
    execution_id,
    task_id,
    account_id,
    encrypted_data,
):

    try:

        if (
            not isinstance(encrypted_data, bytes)
            or not 28 <= len(encrypted_data) <= MAX_RECORD_BYTES
        ):

            raise ValueError(
                "Invalid encrypted claim history."
            )

        plaintext = decrypt(
            encrypted_data,
            derive_history_key(vault_key),
            build_aad(
                execution_id,
                task_id,
                account_id,
            ),
        )

        payload = json.loads(plaintext)

        expected_fields = {
            "version",
            "execution_id",
            "task_id",
            "account_id",
            "claim_fingerprint",
            "outcome",
            "resulting_state",
            "resolved_at",
        }

        if (
            not isinstance(payload, dict)
            or set(payload) != expected_fields
            or type(payload["version"]) is not int
            or payload["version"] != VERSION
        ):

            raise ValueError(
                "Invalid claim resolution payload."
            )

        record = ClaimResolutionRecord(
            execution_id=payload["execution_id"],
            task_id=payload["task_id"],
            account_id=payload["account_id"],
            claim_fingerprint=payload[
                "claim_fingerprint"
            ],
            outcome=ClaimResolutionOutcome(
                payload["outcome"]
            ),
            resulting_state=RotationState(
                payload["resulting_state"]
            ),
            resolved_at=datetime.fromisoformat(
                payload["resolved_at"]
            ),
        )

        if (
            record.execution_id != execution_id
            or record.task_id != task_id
            or record.account_id != account_id
        ):

            raise ValueError(
                "Claim resolution identity mismatch."
            )

        return validate_record(record)

    except Exception:

        raise ClaimResolutionHistoryError(
            "Claim resolution history authentication failed."
        ) from None


def require_transaction(connection):

    if not connection.in_transaction:

        raise ClaimResolutionHistoryError(
            "Claim history requires an active transaction."
        )


def initialize_claim_history(connection):

    require_transaction(connection)

    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS claim_resolution_history (
            execution_id TEXT PRIMARY KEY NOT NULL,
            task_id TEXT NOT NULL,
            account_id TEXT NOT NULL,
            encrypted_data BLOB NOT NULL
        )
        """
    )

    connection.execute(
        """
        CREATE INDEX IF NOT EXISTS
        claim_resolution_history_task_index
        ON claim_resolution_history(task_id)
        """
    )


def read_resolution(
    connection,
    vault_key,
    execution_id,
):

    require_transaction(connection)

    validate_fingerprint(execution_id)

    row = connection.execute(
        """
        SELECT execution_id, task_id,
               account_id, encrypted_data
        FROM claim_resolution_history
        WHERE execution_id = ?
        """,
        (execution_id,),
    ).fetchone()

    if row is None:

        return None

    return decrypt_resolution(
        vault_key,
        *row,
    )


def insert_resolution(
    connection,
    vault_key,
    record,
):

    require_transaction(connection)

    validate_record(record)

    task = connection.execute(
        """
        SELECT account_id, state, created_at, updated_at
        FROM rotation_tasks
        WHERE id = ?
        """,
        (record.task_id,),
    ).fetchone()

    if task is None:

        raise ClaimResolutionHistoryError(
            "Associated rotation task is missing."
        )

    if task[0] != record.account_id:

        raise ClaimResolutionHistoryError(
            "Claim history account identity mismatch."
        )

    if task[1] != record.resulting_state.value:

        raise ClaimResolutionHistoryError(
            "Claim history state mismatch."
        )

    try:

        created_at = datetime.fromisoformat(task[2])

        updated_at = datetime.fromisoformat(task[3])

        valid_timestamp = (
            created_at.utcoffset() is not None
            and updated_at.utcoffset() is not None
            and created_at <= updated_at <= record.resolved_at
        )

    except (ValueError, TypeError):

        valid_timestamp = False

    if not valid_timestamp:

        raise ClaimResolutionHistoryError(
            "Invalid claim history timestamps."
        )

    encrypted_data = encrypt_resolution(
        vault_key,
        record,
    )

    try:

        connection.execute(
            """
            INSERT INTO claim_resolution_history (
                execution_id,
                task_id,
                account_id,
                encrypted_data
            )
            VALUES (?, ?, ?, ?)
            """,
            (
                record.execution_id,
                record.task_id,
                record.account_id,
                encrypted_data,
            ),
        )

    except sqlite3.IntegrityError:

        raise ClaimResolutionHistoryError(
            "Duplicate or invalid claim resolution history."
        ) from None

    return record
