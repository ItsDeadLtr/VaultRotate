from vaultrotate.storage.claim_history_integrity import (
    inspect_claim_history_integrity,
)

from vaultrotate.storage.manual_recovery_history_integrity import (
    inspect_manual_history_integrity,
)

from dataclasses import dataclass
from vaultrotate.storage.intervention_integrity import inspect_intervention_integrity
from enum import Enum

from vaultrotate.core.rotation import (
    RotationState,
    TERMINAL_STATES,
)

from vaultrotate.security.recovery_crypto import (
    decrypt_recovery,
    RecoveryCryptoError,
)


class RecoveryIssueType(str, Enum):

    STAGED_REPLACEMENT = "Staged replacement"
    INTERRUPTED_ROTATION = "Interrupted rotation"
    VERIFICATION_REQUIRED = "Verification required"
    COMMIT_REQUIRED = "Commit reconciliation required"
    MISSING_RECOVERY = "Missing recovery record"
    MISSING_CREDENTIAL = "Missing original credential"
    ORPHANED_RECOVERY = "Orphaned recovery record"
    CORRUPTED_RECOVERY = "Corrupted recovery record"
    IDENTITY_MISMATCH = "Recovery identity mismatch"
    INCONSISTENT_STATE = "Inconsistent rotation state"
    INTERVENTION_INCONSISTENCY = "Authentication intervention inconsistency"

    MANUAL_HISTORY_INCONSISTENCY = "Manual reconciliation history inconsistency"

    CLAIM_HISTORY_INCONSISTENCY = "Execution claim history inconsistency"


@dataclass(frozen=True)
class RecoveryIssue:

    task_id: str
    account_id: str
    issue_type: RecoveryIssueType
    message: str


@dataclass(frozen=True)
class ReconciliationReport:

    total_tasks: int
    total_recovery_records: int
    issues: tuple[RecoveryIssue, ...]

    @property
    def requires_attention(self):
        return bool(self.issues)

    @property
    def affected_accounts(self):
        return len({
            issue.account_id
            for issue in self.issues
        })

    @property
    def blocked_account_ids(self):
        return frozenset(
            issue.account_id
            for issue in self.issues
        )

    @property
    def issue_count(self):
        return len(self.issues)


class RecoveryReconciler:

    def __init__(self, journal, repository):

        if repository._journal is not journal:
            raise ValueError(
                "Repository and journal must share "
                "the same vault session."
            )

        self._journal = journal
        self._repository = repository

    def inspect(self):

        issues = []

        def add_issue(
            task_id,
            account_id,
            issue_type,
            message,
        ):
            issues.append(
                RecoveryIssue(
                    task_id=task_id,
                    account_id=account_id,
                    issue_type=issue_type,
                    message=message,
                )
            )

        with self._journal._connection() as connection:

            connection.execute("BEGIN")

            key = self._journal._require_key()

            task_rows = connection.execute(
                """
                SELECT id, account_id, risk_score,
                       state, created_at, updated_at
                FROM rotation_tasks
                """
            ).fetchall()

            tasks = {
                row[0]: self._repository._deserialize(row)
                for row in task_rows
            }

            history_report = inspect_manual_history_integrity(
                connection,
                key,
                tasks,
            )

            for issue in history_report.issues:

                add_issue(
                    issue.task_id,
                    issue.account_id,
                    RecoveryIssueType.MANUAL_HISTORY_INCONSISTENCY,
                    issue.message,
                )

            claim_history = inspect_claim_history_integrity(
                connection,
                key,
                tasks,
            )

            for issue in claim_history.issues:

                add_issue(
                    issue.task_id or "",
                    issue.account_id or "",
                    RecoveryIssueType.CLAIM_HISTORY_INCONSISTENCY,
                    issue.message,
                )
            recovery_rows = connection.execute(
                """
                SELECT task_id,
                       account_id,
                       encrypted_data
                FROM recovery_journal
                """
            ).fetchall()

            recovery = {
                row[0]: row
                for row in recovery_rows
            }

            credential_ids = {
                row[0]
                for row in connection.execute(
                    "SELECT id FROM credentials"
                ).fetchall()
            }

            intervention_report = inspect_intervention_integrity(connection, key, tasks)
            for issue in intervention_report.issues:
                add_issue(issue.task_id, issue.account_id, RecoveryIssueType.INTERVENTION_INCONSISTENCY, issue.message)

            for task_id, row in recovery.items():

                account_id = row[1]

                try:
                    record = decrypt_recovery(
                        key,
                        task_id,
                        account_id,
                        row[2],
                    )
                    del record

                except RecoveryCryptoError:
                    add_issue(
                        task_id,
                        account_id,
                        RecoveryIssueType.CORRUPTED_RECOVERY,
                        "Recovery authentication failed.",
                    )

                if task_id not in tasks:
                    add_issue(
                        task_id,
                        account_id,
                        RecoveryIssueType.ORPHANED_RECOVERY,
                        "Recovery record has no rotation task.",
                    )

                    if account_id not in credential_ids:
                        add_issue(
                            task_id,
                            account_id,
                            RecoveryIssueType.MISSING_CREDENTIAL,
                            "Original credential is missing.",
                        )

                elif tasks[task_id].account_id != account_id:
                    add_issue(
                        task_id,
                        account_id,
                        RecoveryIssueType.IDENTITY_MISMATCH,
                        "Recovery and task identities differ.",
                    )

                    add_issue(
                        task_id,
                        tasks[task_id].account_id,
                        RecoveryIssueType.IDENTITY_MISMATCH,
                        "Rotation task references different recovery data.",
                    )

            for task in tasks.values():

                row = recovery.get(task.id)
                has_recovery = row is not None

                if task.state in TERMINAL_STATES:

                    if has_recovery:
                        add_issue(
                            task.id,
                            task.account_id,
                            RecoveryIssueType.INCONSISTENT_STATE,
                            "Terminal task retains recovery data.",
                        )

                    continue

                if task.account_id not in credential_ids:
                    add_issue(
                        task.id,
                        task.account_id,
                        RecoveryIssueType.MISSING_CREDENTIAL,
                        "Original credential is missing.",
                    )

                if task.state in {RotationState.PENDING, RotationState.DEFERRED}:

                    if has_recovery:
                        add_issue(
                            task.id,
                            task.account_id,
                            RecoveryIssueType.INCONSISTENT_STATE,
                            "Pending or deferred task already has a replacement.",
                        )

                    continue

                if task.state == RotationState.SAVED:
                    add_issue(
                        task.id,
                        task.account_id,
                        RecoveryIssueType.INCONSISTENT_STATE,
                        "Legacy saved state requires reconciliation.",
                    )
                    continue

                if not has_recovery:
                    add_issue(
                        task.id,
                        task.account_id,
                        RecoveryIssueType.MISSING_RECOVERY,
                        "Expected recovery record is missing.",
                    )
                    continue

                classifications = {
                    RotationState.GENERATED: (
                        RecoveryIssueType.STAGED_REPLACEMENT,
                        "A staged replacement requires review.",
                    ),
                    RotationState.RECOVERY_REQUIRED: (
                        RecoveryIssueType.INTERRUPTED_ROTATION,
                        "Website password status is uncertain.",
                    ),
                    RotationState.CHANGED: (
                        RecoveryIssueType.VERIFICATION_REQUIRED,
                        "Replacement password requires verification.",
                    ),
                    RotationState.VERIFIED: (
                        RecoveryIssueType.COMMIT_REQUIRED,
                        "Verified replacement awaits reconciliation.",
                    ),
                }

                classification = classifications.get(
                    task.state
                )

                if classification is not None:

                    issue_type, message = classification

                    add_issue(
                        task.id,
                        task.account_id,
                        issue_type,
                        message,
                    )

        issues.sort(
            key=lambda issue: (
                issue.account_id,
                issue.task_id,
                issue.issue_type.value,
            )
        )

        return ReconciliationReport(
            total_tasks=len(tasks),
            total_recovery_records=len(recovery),
            issues=tuple(issues),
        )
