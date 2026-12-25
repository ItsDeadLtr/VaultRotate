import json
import re
import sqlite3

from dataclasses import dataclass
from datetime import datetime

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from vaultrotate.core.manual_recovery import (
    ManualRecoveryOutcome,
    RECOVERABLE_STATES,
)

from vaultrotate.core.rotation import RotationState

from vaultrotate.security.encryption import (
    encrypt,
    decrypt,
)


KEY_CONTEXT = b"VaultRotate:manual-recovery-history-key:v1"

RECORD_CONTEXT = "VaultRotate:manual-recovery-history"

VERSION = 1

MAX_RECORD_BYTES = 16384


class ManualRecoveryHistoryError(RuntimeError):
    pass


@dataclass(frozen=True)
class ManualRecoveryHistoryRecord:

    task_id: str

    account_id: str

    outcome: ManualRecoveryOutcome

    previous_state: RotationState

    original_fingerprint: str

    resulting_fingerprint: str

    recovery_fingerprint: str

    credential_updated: bool

    reconciled_at: datetime


def validate_identifier(value):

    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > 256
    ):

        raise ManualRecoveryHistoryError(
            "Invalid history identifier."
        )


def validate_fingerprint(value):

    if (
        not isinstance(value, str)
        or re.fullmatch(
            r"[0-9a-f]{64}",
            value,
        ) is None
    ):

        raise ManualRecoveryHistoryError(
            "Invalid history fingerprint."
        )


def validate_history_record(record):

    if not isinstance(
        record,
        ManualRecoveryHistoryRecord,
    ):

        raise ManualRecoveryHistoryError(
            "Invalid reconciliation history record."
        )

    validate_identifier(record.task_id)

    validate_identifier(record.account_id)

    if (
        not isinstance(
            record.outcome,
            ManualRecoveryOutcome,
        )
        or record.outcome == ManualRecoveryOutcome.UNKNOWN
    ):

        raise ManualRecoveryHistoryError(
            "Invalid reconciliation outcome."
        )

    if (
        not isinstance(
            record.previous_state,
            RotationState,
        )
        or record.previous_state not in RECOVERABLE_STATES
    ):

        raise ManualRecoveryHistoryError(
            "Invalid previous rotation state."
        )

    validate_fingerprint(
        record.original_fingerprint
    )

    validate_fingerprint(
        record.resulting_fingerprint
    )

    validate_fingerprint(
        record.recovery_fingerprint
    )

    if type(record.credential_updated) is not bool:

        raise ManualRecoveryHistoryError(
            "Invalid credential update indicator."
        )

    fingerprints_changed = (
        record.original_fingerprint
        != record.resulting_fingerprint
    )

    if (
        fingerprints_changed
        != record.credential_updated
    ):

        raise ManualRecoveryHistoryError(
            "Credential update fingerprint mismatch."
        )

    if (
        record.outcome
        == ManualRecoveryOutcome.ORIGINAL_CONFIRMED
        and record.credential_updated
    ):

        raise ManualRecoveryHistoryError(
            "Original credential must remain unchanged."
        )

    if (
        not isinstance(
            record.reconciled_at,
            datetime,
        )
        or record.reconciled_at.utcoffset() is None
    ):

        raise ManualRecoveryHistoryError(
            "Invalid reconciliation timestamp."
        )

    return record


def derive_history_key(vault_key):

    if (
        not isinstance(vault_key, bytes)
        or len(vault_key) != 32
    ):

        raise ManualRecoveryHistoryError(
            "Invalid vault encryption key."
        )

    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=KEY_CONTEXT,
    ).derive(vault_key)


def build_history_aad(task_id, account_id):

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


def encrypt_history(vault_key, record):

    validate_history_record(record)

    payload = json.dumps(
        {
            "version": VERSION,
            "task_id": record.task_id,
            "account_id": record.account_id,
            "outcome": record.outcome.value,
            "previous_state": record.previous_state.value,
            "original_fingerprint": record.original_fingerprint,
            "resulting_fingerprint": record.resulting_fingerprint,
            "recovery_fingerprint": record.recovery_fingerprint,
            "credential_updated": record.credential_updated,
            "reconciled_at": record.reconciled_at.isoformat(),
        },
        ensure_ascii=True,
        separators=(",", ":"),
    ).encode("utf-8")

    key = derive_history_key(vault_key)

    aad = build_history_aad(
        record.task_id,
        record.account_id,
    )

    encrypted_data = encrypt(
        payload,
        key,
        aad,
    )

    if len(encrypted_data) > MAX_RECORD_BYTES:

        raise ManualRecoveryHistoryError(
            "History record exceeds size limit."
        )

    return encrypted_data


def decrypt_history(
    vault_key,
    task_id,
    account_id,
    encrypted_data,
):

    try:

        if (
            not isinstance(
                encrypted_data,
                bytes,
            )
            or not 28 <= len(encrypted_data) <= MAX_RECORD_BYTES
        ):

            raise ManualRecoveryHistoryError(
                "Invalid encrypted history record."
            )

        key = derive_history_key(vault_key)

        aad = build_history_aad(
            task_id,
            account_id,
        )

        plaintext = decrypt(
            encrypted_data,
            key,
            aad,
        )

        payload = json.loads(plaintext)

        if not isinstance(payload, dict):

            raise ManualRecoveryHistoryError(
                "Invalid history payload."
            )

        expected_fields = {
            "version",
            "task_id",
            "account_id",
            "outcome",
            "previous_state",
            "original_fingerprint",
            "resulting_fingerprint",
            "recovery_fingerprint",
            "credential_updated",
            "reconciled_at",
        }

        if set(payload) != expected_fields:

            raise ManualRecoveryHistoryError(
                "Invalid history fields."
            )

        if (
            type(payload["version"]) is not int
            or payload["version"] != VERSION
        ):

            raise ManualRecoveryHistoryError(
                "Unsupported history version."
            )

        record = ManualRecoveryHistoryRecord(
            task_id=payload["task_id"],
            account_id=payload["account_id"],
            outcome=ManualRecoveryOutcome(
                payload["outcome"]
            ),
            previous_state=RotationState(
                payload["previous_state"]
            ),
            original_fingerprint=payload[
                "original_fingerprint"
            ],
            resulting_fingerprint=payload[
                "resulting_fingerprint"
            ],
            recovery_fingerprint=payload[
                "recovery_fingerprint"
            ],
            credential_updated=payload[
                "credential_updated"
            ],
            reconciled_at=datetime.fromisoformat(
                payload["reconciled_at"]
            ),
        )

        if (
            record.task_id != task_id
            or record.account_id != account_id
        ):

            raise ManualRecoveryHistoryError(
                "History identity mismatch."
            )

        return validate_history_record(record)

    except Exception:

        raise ManualRecoveryHistoryError(
            "Reconciliation history authentication failed."
        ) from None


def initialize_history(connection):

    if not connection.in_transaction:

        raise ManualRecoveryHistoryError(
            "History initialization requires an active transaction."
        )

    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS manual_recovery_history (
            task_id TEXT PRIMARY KEY NOT NULL,
            account_id TEXT NOT NULL,
            encrypted_data BLOB NOT NULL
        )
        """
    )

    connection.execute(
        """
        CREATE INDEX IF NOT EXISTS
        manual_recovery_history_account_index
        ON manual_recovery_history(account_id)
        """
    )


def read_history(
    connection,
    vault_key,
    task_id,
):

    if not connection.in_transaction:

        raise ManualRecoveryHistoryError(
            "History reads require an active transaction."
        )

    validate_identifier(task_id)

    row = connection.execute(
        """
        SELECT task_id, account_id, encrypted_data
        FROM manual_recovery_history
        WHERE task_id = ?
        """,
        (task_id,),
    ).fetchone()

    if row is None:

        return None

    return decrypt_history(
        vault_key,
        row[0],
        row[1],
        row[2],
    )


def insert_history(
    connection,
    vault_key,
    record,
):

    if not connection.in_transaction:

        raise ManualRecoveryHistoryError(
            "History writes require an active transaction."
        )

    validate_history_record(record)

    task = connection.execute(
        """
        SELECT account_id, state, updated_at
        FROM rotation_tasks
        WHERE id = ?
        """,
        (record.task_id,),
    ).fetchone()

    if task is None:

        raise ManualRecoveryHistoryError(
            "Associated rotation task is missing."
        )

    if task[0] != record.account_id:

        raise ManualRecoveryHistoryError(
            "History account identity mismatch."
        )

    if task[1] != RotationState.MANUALLY_RECONCILED.value:

        raise ManualRecoveryHistoryError(
            "Rotation task has not been manually reconciled."
        )

    try:

        task_timestamp = datetime.fromisoformat(
            task[2]
        )

    except (ValueError, TypeError):

        raise ManualRecoveryHistoryError(
            "Invalid rotation timestamp."
        ) from None

    if task_timestamp != record.reconciled_at:

        raise ManualRecoveryHistoryError(
            "Reconciliation timestamp mismatch."
        )

    recovery = connection.execute(
        """
        SELECT 1 FROM recovery_journal
        WHERE task_id = ? OR account_id = ?
        """,
        (
            record.task_id,
            record.account_id,
        ),
    ).fetchone()

    if recovery is not None:

        raise ManualRecoveryHistoryError(
            "Unresolved recovery data remains."
        )

    encrypted_data = encrypt_history(
        vault_key,
        record,
    )

    try:

        connection.execute(
            """
            INSERT INTO manual_recovery_history (
                task_id,
                account_id,
                encrypted_data
            )
            VALUES (?, ?, ?)
            """,
            (
                record.task_id,
                record.account_id,
                encrypted_data,
            ),
        )

    except sqlite3.IntegrityError:

        raise ManualRecoveryHistoryError(
            "Duplicate or invalid reconciliation history."
        ) from None

    return record
