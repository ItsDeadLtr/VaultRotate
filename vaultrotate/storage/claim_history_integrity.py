from vaultrotate.storage.manual_recovery_history import (
    decrypt_history,
    ManualRecoveryHistoryError,
)

from vaultrotate.storage.claim_resolution_history import (
    ClaimResolutionOutcome,
)

from dataclasses import dataclass

from vaultrotate.core.rotation import (
    RotationState,
    ALLOWED_TRANSITIONS,
)

from vaultrotate.storage.credential_guard import (
    table_exists,
)

from vaultrotate.storage.execution_claim import (
    decrypt_claim,
    ExecutionClaimError,
)

from vaultrotate.storage.claim_resolution_history import (
    decrypt_resolution,
    ClaimResolutionHistoryError,
)


@dataclass(frozen=True)
class ClaimHistoryIntegrityIssue:

    task_id: str | None
    account_id: str | None
    message: str


@dataclass(frozen=True)
class ClaimHistoryIntegrityReport:

    total_records: int
    issues: tuple[ClaimHistoryIntegrityIssue, ...]

    @property
    def valid(self):

        return not self.issues


def is_reachable_state(previous, current):

    if not isinstance(previous, RotationState):
        return False

    if not isinstance(current, RotationState):
        return False

    visited = set()

    remaining = [previous]

    while remaining:

        state = remaining.pop()

        if state == current:
            return True

        if state in visited:
            continue

        visited.add(state)

        remaining.extend(
            ALLOWED_TRANSITIONS[state]
        )

        # Manual reconciliation is deliberately
        # excluded from generic transitions.
        #
        # Recognize its protected historical path.

        if state in {
            RotationState.GENERATED,
            RotationState.CHANGED,
            RotationState.VERIFIED,
            RotationState.RECOVERY_REQUIRED,
        }:

            remaining.append(
                RotationState.MANUALLY_RECONCILED
            )

    return False


def inspect_claim_history_integrity(
    connection,
    key,
    tasks,
):

    if not connection.in_transaction:

        raise ClaimResolutionHistoryError(
            "Claim history validation requires "
            "an active transaction."
        )

    issues = []

    records = {}

    fingerprints = set()

    password_reconciliations = set()

    total_records = 0

    def add_issue(
        task_id,
        account_id,
        message,
    ):

        issues.append(
            ClaimHistoryIntegrityIssue(
                task_id=task_id,
                account_id=account_id,
                message=message,
            )
        )

    if table_exists(
        connection,
        "claim_resolution_history",
    ):

        rows = connection.execute(
            """
            SELECT execution_id, task_id,
                   account_id, encrypted_data
            FROM claim_resolution_history
            """
        ).fetchall()

        for row in rows:

            total_records += 1

            execution_id, task_id, account_id, data = row

            try:

                record = decrypt_resolution(
                    key,
                    execution_id,
                    task_id,
                    account_id,
                    data,
                )

            except ClaimResolutionHistoryError:

                add_issue(
                    task_id,
                    account_id,
                    "Claim history authentication failed.",
                )

                continue

            if execution_id in records:

                add_issue(
                    task_id,
                    account_id,
                    "Duplicate execution history.",
                )

                continue

            records[execution_id] = record

            if record.claim_fingerprint in fingerprints:

                add_issue(
                    task_id,
                    account_id,
                    "Duplicate resolved claim fingerprint.",
                )

            fingerprints.add(
                record.claim_fingerprint
            )

            if record.outcome == ClaimResolutionOutcome.PASSWORD_RECONCILED:

                if task_id in password_reconciliations:

                    add_issue(
                        task_id,
                        account_id,
                        "Multiple password reconciliation claims for one task.",
                    )

                password_reconciliations.add(task_id)

                if not table_exists(
                    connection,
                    "manual_recovery_history",
                ):

                    add_issue(
                        task_id,
                        account_id,
                        "Required manual recovery history is missing.",
                    )

                else:

                    manual_rows = connection.execute(
                        '''
                        SELECT task_id, account_id, encrypted_data
                        FROM manual_recovery_history
                        WHERE task_id = ?
                        ''',
                        (task_id,),
                    ).fetchall()

                    if len(manual_rows) != 1:

                        add_issue(
                            task_id,
                            account_id,
                            "Expected exactly one manual recovery history record.",
                        )

                    else:

                        try:

                            manual_record = decrypt_history(
                                key,
                                *manual_rows[0],
                            )

                        except ManualRecoveryHistoryError:

                            add_issue(
                                task_id,
                                account_id,
                                "Linked manual recovery history authentication failed.",
                            )

                        else:

                            if (
                                manual_record.task_id != record.task_id
                                or manual_record.account_id != record.account_id
                            ):

                                add_issue(
                                    task_id,
                                    account_id,
                                    "Claim and manual recovery history identity mismatch.",
                                )

                            if manual_record.reconciled_at > record.resolved_at:

                                add_issue(
                                    task_id,
                                    account_id,
                                    "Claim resolution precedes manual password reconciliation.",
                                )
            task = tasks.get(task_id)

            if task is None:

                add_issue(
                    task_id,
                    account_id,
                    "Orphaned claim resolution history.",
                )

                continue

            if task.account_id != account_id:

                add_issue(
                    task_id,
                    account_id,
                    "Claim history account identity mismatch.",
                )

            if not is_reachable_state(
                record.resulting_state,
                task.state,
            ):

                add_issue(
                    task_id,
                    account_id,
                    "Claim history lifecycle mismatch.",
                )

            if (
                task.created_at.utcoffset() is None
                or task.updated_at.utcoffset() is None
                or task.updated_at < task.created_at
            ):

                add_issue(
                    task_id,
                    account_id,
                    "Invalid rotation task timestamps.",
                )

            elif record.resolved_at < task.created_at:

                add_issue(
                    task_id,
                    account_id,
                    "Claim resolution precedes task creation.",
                )

            elif (
                task.state != record.resulting_state
                and task.updated_at < record.resolved_at
            ):

                add_issue(
                    task_id,
                    account_id,
                    "Rotation state predates claim resolution.",
                )

    if table_exists(
        connection,
        "execution_claims",
    ):

        rows = connection.execute(
            """
            SELECT id, encrypted_data
            FROM execution_claims
            """
        ).fetchall()

        if len(rows) > 1:

            add_issue(
                None,
                None,
                "Multiple persistent execution claims.",
            )

        for claim_id, data in rows:

            if claim_id != 1:

                add_issue(
                    None,
                    None,
                    "Invalid execution claim identifier.",
                )

                continue

            try:

                claim = decrypt_claim(
                    key,
                    data,
                )

            except ExecutionClaimError:

                add_issue(
                    None,
                    None,
                    "Execution claim authentication failed.",
                )

                continue

            if claim.execution_id in records:

                add_issue(
                    claim.task_id,
                    claim.account_id,
                    "Previously resolved execution claim replayed.",
                )

            task = tasks.get(
                claim.task_id
            )

            if task is None:

                add_issue(
                    claim.task_id,
                    claim.account_id,
                    "Execution claim references a missing task.",
                )

            elif task.account_id != claim.account_id:

                add_issue(
                    claim.task_id,
                    claim.account_id,
                    "Execution claim account identity mismatch.",
                )

    issues.sort(
        key=lambda issue: (
            issue.account_id or "",
            issue.task_id or "",
            issue.message,
        )
    )

    return ClaimHistoryIntegrityReport(
        total_records=total_records,
        issues=tuple(issues),
    )


def require_claim_not_resolved(
    connection,
    key,
    execution_id,
):

    if not connection.in_transaction:

        raise ClaimResolutionHistoryError(
            "Claim replay validation requires "
            "an active transaction."
        )

    if not table_exists(
        connection,
        "claim_resolution_history",
    ):

        return

    rows = connection.execute(
        """
        SELECT execution_id, task_id,
               account_id, encrypted_data
        FROM claim_resolution_history
        """
    ).fetchall()

    for row in rows:

        record = decrypt_resolution(
            key,
            *row,
        )

        if record.execution_id == execution_id:

            raise ClaimResolutionHistoryError(
                "Execution claim has already been resolved."
            )
