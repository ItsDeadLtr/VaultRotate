from dataclasses import dataclass

from vaultrotate.core.rotation import RotationState

from vaultrotate.storage.manual_recovery_history import (
    ManualRecoveryHistoryError,
    decrypt_history,
)


@dataclass(frozen=True)
class ManualHistoryIntegrityIssue:

    task_id: str

    account_id: str

    message: str


@dataclass(frozen=True)
class ManualHistoryIntegrityReport:

    total_records: int

    issues: tuple[ManualHistoryIntegrityIssue, ...]

    @property
    def valid(self):

        return not self.issues


def inspect_manual_history_integrity(
    connection,
    key,
    tasks,
):

    if not connection.in_transaction:

        raise ManualRecoveryHistoryError(
            "History validation requires an active transaction."
        )

    issues = []

    records = {}

    total_records = 0

    def add_issue(
        task_id,
        account_id,
        message,
    ):

        issues.append(
            ManualHistoryIntegrityIssue(
                task_id=task_id,
                account_id=account_id,
                message=message,
            )
        )

    exists = connection.execute(
        """
        SELECT 1 FROM sqlite_master
        WHERE type = 'table'
          AND name = 'manual_recovery_history'
        """
    ).fetchone()

    if exists is not None:

        rows = connection.execute(
            """
            SELECT task_id, account_id, encrypted_data
            FROM manual_recovery_history
            """
        ).fetchall()

        for task_id, account_id, encrypted_data in rows:

            total_records += 1

            try:

                record = decrypt_history(
                    key,
                    task_id,
                    account_id,
                    encrypted_data,
                )

            except ManualRecoveryHistoryError:

                add_issue(
                    task_id,
                    account_id,
                    "History authentication failed.",
                )

                continue

            if task_id in records:

                add_issue(
                    task_id,
                    account_id,
                    "Duplicate reconciliation history.",
                )

                continue

            records[task_id] = record

            task = tasks.get(task_id)

            if task is None:

                add_issue(
                    task_id,
                    account_id,
                    "Orphaned reconciliation history.",
                )

                continue

            if task.account_id != account_id:

                add_issue(
                    task_id,
                    account_id,
                    "History account identity mismatch.",
                )

            if task.state != RotationState.MANUALLY_RECONCILED:

                add_issue(
                    task_id,
                    account_id,
                    "History references an unreconciled task.",
                )

            if record.reconciled_at != task.updated_at:

                add_issue(
                    task_id,
                    account_id,
                    "Reconciliation timestamp mismatch.",
                )

            if record.reconciled_at < task.created_at:

                add_issue(
                    task_id,
                    account_id,
                    "Reconciliation precedes task creation.",
                )

    for task in tasks.values():

        if task.state != RotationState.MANUALLY_RECONCILED:

            continue

        if task.id not in records:

            add_issue(
                task.id,
                task.account_id,
                "Manual reconciliation history is missing.",
            )

    issues.sort(
        key=lambda issue: (
            issue.account_id,
            issue.task_id,
            issue.message,
        )
    )

    return ManualHistoryIntegrityReport(
        total_records=total_records,
        issues=tuple(issues),
    )
