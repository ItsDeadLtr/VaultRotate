from vaultrotate.storage.claim_history_integrity import (
    inspect_claim_history_integrity,
)

from vaultrotate.storage.manual_recovery_history_integrity import (
    inspect_manual_history_integrity,
)

import hmac
from vaultrotate.storage.intervention_integrity import inspect_intervention_integrity

from dataclasses import dataclass

from vaultrotate.core.rotation import (
    RotationState,
    TERMINAL_STATES,
)

from vaultrotate.security.recovery_crypto import (
    decrypt_recovery,
)

from vaultrotate.storage.credential_version import (
    fingerprint_ciphertext,
)

from vaultrotate.storage.rotation_repository import (
    RotationRepository,
)

from vaultrotate.storage.rotation_version import (
    RotationVersionBinding,
    authenticate_binding,
)


class BackupRotationIntegrityError(RuntimeError):
    pass


@dataclass(frozen=True)
class BackupRotationReport:

    rotation_tasks: int = 0
    recovery_records: int = 0
    version_bindings: int = 0
    review_required: int = 0

    @property
    def requires_attention(self):
        return self.review_required > 0


def verify_rotation_integrity(connection, key):

    tables = {
        row[0]
        for row in connection.execute(
            """
            SELECT name FROM sqlite_master
            WHERE type = 'table'
            """
        )
    }

    credentials = dict(
        connection.execute(
            """
            SELECT id, encrypted_data
            FROM credentials
            """
        ).fetchall()
    )

    tasks = {}
    recovery = {}
    versions = {}
    review = set()
    active_accounts = set()
    recovery_accounts = set()

    if "rotation_tasks" in tables:

        rows = connection.execute(
            """
            SELECT id, account_id, risk_score,
                   state, created_at, updated_at
            FROM rotation_tasks
            """
        )

        for row in rows:

            task = RotationRepository._deserialize(
                row
            )

            if (
                not isinstance(task.id, str)
                or not task.id.strip()
                or not isinstance(task.account_id, str)
                or not task.account_id.strip()
                or type(task.risk_score) is not int
                or not 0 <= task.risk_score <= 100
                or task.created_at.utcoffset() is None
                or task.updated_at.utcoffset() is None
                or task.updated_at < task.created_at
            ):
                raise BackupRotationIntegrityError(
                    "Invalid rotation task metadata."
                )

            if task.id in tasks:
                raise BackupRotationIntegrityError(
                    "Duplicate rotation task."
                )

            if task.state not in TERMINAL_STATES:

                if task.account_id in active_accounts:
                    raise BackupRotationIntegrityError(
                        "Duplicate active rotation."
                    )

                active_accounts.add(task.account_id)

            tasks[task.id] = task

    if "recovery_journal" in tables:

        rows = connection.execute(
            """
            SELECT task_id, account_id,
                   encrypted_data
            FROM recovery_journal
            """
        )

        for task_id, account_id, encrypted_data in rows:

            record = decrypt_recovery(
                key,
                task_id,
                account_id,
                encrypted_data,
            )

            del record

            if (
                task_id in recovery
                or account_id in recovery_accounts
            ):
                raise BackupRotationIntegrityError(
                    "Duplicate recovery record."
                )

            recovery_accounts.add(account_id)
            recovery[task_id] = account_id

            if task_id not in tasks:
                raise BackupRotationIntegrityError(
                    "Orphaned recovery record."
                )

            if tasks[task_id].account_id != account_id:
                raise BackupRotationIntegrityError(
                    "Recovery account identity mismatch."
                )

            if account_id not in credentials:
                raise BackupRotationIntegrityError(
                    "Recovery credential is missing."
                )

    if "rotation_versions" in tables:

        rows = connection.execute(
            """
            SELECT task_id, account_id,
                   fingerprint, authentication_tag
            FROM rotation_versions
            """
        )

        for row in rows:

            binding = RotationVersionBinding(
                task_id=row[0],
                account_id=row[1],
                fingerprint=row[2],
            )

            tag = row[3]

            if (
                not isinstance(binding.fingerprint, str)
                or len(binding.fingerprint) != 64
                or any(
                    char not in "0123456789abcdef"
                    for char in binding.fingerprint
                )
            ):
                raise BackupRotationIntegrityError(
                    "Invalid credential fingerprint."
                )

            expected = authenticate_binding(
                key,
                binding,
            )

            if (
                not isinstance(tag, bytes)
                or not hmac.compare_digest(
                    expected,
                    tag,
                )
            ):
                raise BackupRotationIntegrityError(
                    "Version binding authentication failed."
                )

            if binding.task_id in versions:
                raise BackupRotationIntegrityError(
                    "Duplicate version binding."
                )

            task = tasks.get(binding.task_id)

            if task is None:
                raise BackupRotationIntegrityError(
                    "Orphaned version binding."
                )

            if task.account_id != binding.account_id:
                raise BackupRotationIntegrityError(
                    "Version binding identity mismatch."
                )

            versions[binding.task_id] = binding

            if task.state not in TERMINAL_STATES:

                if binding.account_id not in credentials:
                    raise BackupRotationIntegrityError(
                        "Bound credential is missing."
                    )

                current = fingerprint_ciphertext(
                    credentials[binding.account_id]
                )

                if not hmac.compare_digest(
                    current,
                    binding.fingerprint,
                ):
                    review.add(task.id)

    intervention_report = inspect_intervention_integrity(connection, key, tasks)
    if not intervention_report.valid:
        raise BackupRotationIntegrityError(intervention_report.issues[0].message)

    manual_history = inspect_manual_history_integrity(
        connection,
        key,
        tasks,
    )

    if not manual_history.valid:

        raise BackupRotationIntegrityError(
            manual_history.issues[0].message
        )

    claim_history = inspect_claim_history_integrity(
        connection,
        key,
        tasks,
    )

    if not claim_history.valid:

        raise BackupRotationIntegrityError(
            claim_history.issues[0].message
        )
    required_recovery_states = {
        RotationState.GENERATED,
        RotationState.CHANGED,
        RotationState.VERIFIED,
        RotationState.RECOVERY_REQUIRED,
    }

    for task in tasks.values():

        has_recovery = task.id in recovery
        has_binding = task.id in versions

        if task.state in TERMINAL_STATES:

            if has_recovery:
                raise BackupRotationIntegrityError(
                    "Terminal rotation retains recovery data."
                )

            continue

        if task.account_id not in credentials:
            raise BackupRotationIntegrityError(
                "Rotation credential is missing."
            )

        if task.state == RotationState.DEFERRED:
            if has_recovery:
                raise BackupRotationIntegrityError("Deferred rotation retains recovery data.")
            review.add(task.id)
            continue

        if task.state == RotationState.PENDING:

            if has_recovery:
                raise BackupRotationIntegrityError(
                    "Pending rotation retains recovery data."
                )

            continue

        if task.state in required_recovery_states:

            if not has_recovery:
                raise BackupRotationIntegrityError(
                    "Required recovery record is missing."
                )

            review.add(task.id)

            if (
                "rotation_versions" in tables
                and not has_binding
            ):
                raise BackupRotationIntegrityError(
                    "Required version binding is missing."
                )

        elif task.state == RotationState.SAVED:

            review.add(task.id)

    return BackupRotationReport(
        rotation_tasks=len(tasks),
        recovery_records=len(recovery),
        version_bindings=len(versions),
        review_required=len(review),
    )
