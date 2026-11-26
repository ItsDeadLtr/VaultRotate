from dataclasses import dataclass

from vaultrotate.core.rotation import RotationState

from vaultrotate.core.authentication_challenge import (
    ChallengeStage,
)

from vaultrotate.storage.intervention_repository import (
    decrypt_intervention,
    InterventionRepositoryError,
)


@dataclass(frozen=True)
class InterventionIntegrityIssue:

    task_id: str
    account_id: str
    message: str


@dataclass(frozen=True)
class InterventionIntegrityReport:

    total_records: int
    pending_records: int
    issues: tuple[InterventionIntegrityIssue, ...]

    @property
    def valid(self):
        return not self.issues


def inspect_intervention_integrity(
    connection,
    key,
    tasks,
):

    issues = []
    pending = {}
    pending_accounts = set()
    total_records = 0
    pending_records = 0

    def add_issue(task_id, account_id, message):

        issues.append(
            InterventionIntegrityIssue(
                task_id=task_id,
                account_id=account_id,
                message=message,
            )
        )

    exists = connection.execute(
        """
        SELECT 1
        FROM sqlite_master
        WHERE type = 'table'
          AND name = 'authentication_interventions'
        """
    ).fetchone()

    if exists is not None:

        rows = connection.execute(
            """
            SELECT id, task_id, account_id,
                   encrypted_data
            FROM authentication_interventions
            """
        )

        for row in rows:

            total_records += 1

            intervention_id, task_id, account_id, data = row

            try:

                intervention = decrypt_intervention(
                    key,
                    intervention_id,
                    task_id,
                    account_id,
                    data,
                )

            except InterventionRepositoryError:

                add_issue(
                    task_id,
                    account_id,
                    "Intervention authentication failed.",
                )

                continue

            task = tasks.get(task_id)

            if task is None:

                add_issue(
                    task_id,
                    account_id,
                    "Orphaned authentication intervention.",
                )

                continue

            if task.account_id != account_id:

                add_issue(
                    task_id,
                    account_id,
                    "Intervention account identity mismatch.",
                )

                add_issue(
                    task_id,
                    task.account_id,
                    "Rotation references a mismatched intervention.",
                )

                continue

            if not intervention.is_pending:
                continue

            pending_records += 1

            if (
                task_id in pending
                or account_id in pending_accounts
            ):

                add_issue(
                    task_id,
                    account_id,
                    "Duplicate pending intervention.",
                )

            pending[task_id] = intervention
            pending_accounts.add(account_id)

            if task.state != RotationState.DEFERRED:

                add_issue(
                    task_id,
                    account_id,
                    "Pending intervention has no deferred rotation.",
                )

            if not intervention.is_deferred:

                add_issue(
                    task_id,
                    account_id,
                    "Unsupported pending intervention disposition.",
                )

            if intervention.stage not in {
                ChallengeStage.LOGIN,
                ChallengeStage.PRE_CHANGE,
            }:

                add_issue(
                    task_id,
                    account_id,
                    "Intervention may require password recovery.",
                )

    for task in tasks.values():

        if task.state != RotationState.DEFERRED:
            continue

        if task.id not in pending:

            add_issue(
                task.id,
                task.account_id,
                "Deferred rotation is missing its pending intervention.",
            )

    return InterventionIntegrityReport(
        total_records=total_records,
        pending_records=pending_records,
        issues=tuple(issues),
    )
