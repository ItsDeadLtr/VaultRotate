from vaultrotate.security.claim_review_token import (
    ClaimReviewAuthenticator,
    ClaimReviewTokenError,
)

from vaultrotate.storage.manual_recovery_authorization import (
    require_transaction_reauthentication,
)

import hashlib
import hmac

from dataclasses import dataclass
from datetime import datetime, timezone

from vaultrotate.core.rotation import RotationState

from vaultrotate.core.manual_recovery import (
    ManualRecoveryError,
    ManualRecoveryOutcome,
    ManualRecoveryRequest,
    ManualRecoveryResult,
)

from vaultrotate.core.manual_recovery_controller import (
    ManualRecoveryController,
)

from vaultrotate.storage.stale_claim_inspection import (
    StaleClaimInspector,
    StaleClaimClassification,
    StaleClaimReport,
)

from vaultrotate.storage.rotation_lock import (
    rotation_execution_lock,
)

from vaultrotate.storage.execution_transaction import (
    execution_transaction,
)

from vaultrotate.storage.execution_claim import (
    decrypt_claim,
)

from vaultrotate.storage.credential_version import (
    fingerprint_ciphertext,
)

from vaultrotate.storage.cancellation_guard import (
    require_no_execution_claim,
)

from vaultrotate.storage.manual_recovery_authorization import (
    require_manual_recovery_authorization,
)

from vaultrotate.storage.claim_resolution_history import (
    ClaimResolutionOutcome,
    ClaimResolutionRecord,
    insert_resolution,
    read_resolution,
)

from vaultrotate.storage.backup_rotation_integrity import (
    verify_rotation_integrity,
)


class StaleClaimResolutionError(RuntimeError):
    pass


ELIGIBLE_CLASSIFICATIONS = frozenset({

    StaleClaimClassification.PENDING_CANCELLATION,

    StaleClaimClassification.PASSWORD_RECOVERY,

    StaleClaimClassification.DEFERRED_REVIEW,

    StaleClaimClassification.COMPLETED_REVIEW,

})


@dataclass(frozen=True)
class StaleClaimReview:

    report: StaleClaimReport

    database_fingerprint: str

    session_epoch: int

    issued_at_ns: int = 0

    expires_at_ns: int = 0

    authentication_tag: str = ""

    @property
    def can_request_resolution(self):

        return (
            self.report.classification
            in ELIGIBLE_CLASSIFICATIONS
        )


@dataclass(frozen=True)
class StaleClaimResolutionResult:

    task_id: str

    account_id: str

    outcome: ClaimResolutionOutcome

    state: RotationState

    claim_resolved: bool

    password_recovery: ManualRecoveryResult | None = None

    @property
    def automatically_verified(self):

        return False


def fingerprint_database_snapshot(connection):

    if not connection.in_transaction:

        raise StaleClaimResolutionError(
            "Snapshot validation requires an active transaction."
        )

    digest = hashlib.sha256()

    digest.update(
        b"VaultRotate:claim-review-snapshot:v1\x00"
    )

    for statement in connection.iterdump():

        encoded = statement.encode("utf-8")

        digest.update(
            len(encoded).to_bytes(8, "big")
        )

        digest.update(encoded)

    return digest.hexdigest()


class StaleClaimResolutionController:

    def __init__(
        self,
        journal,
        repository,
        versions,
    ):

        self._inspector = StaleClaimInspector(
            journal,
            repository,
            versions,
        )

        self._recovery = ManualRecoveryController(
            journal,
            repository,
            versions,
        )

        self._journal = journal

        self._repository = repository

        self._versions = versions

        self._vault = journal._vault

        self._review_authenticator = ClaimReviewAuthenticator()

    def review(self):

        try:

            with rotation_execution_lock(
                self._journal._path,
                vault=self._vault,
            ) as lease:

                with execution_transaction(
                    self._journal,
                    lease,
                ) as connection:

                    connection.execute(
                        "PRAGMA query_only = ON"
                    )

                    report = self._inspector._inspect(
                        connection,
                        lease,
                    )

                    epoch, unlocked = (
                        self._vault.session_snapshot()
                    )

                    if not unlocked:

                        raise StaleClaimResolutionError(
                            "The vault must be unlocked."
                        )

                    return self._review_authenticator.issue(
                        StaleClaimReview(
                            report=report,
                            database_fingerprint=(
                                fingerprint_database_snapshot(
                                    connection
                                )
                            ),
                            session_epoch=epoch,
                        )
                    )

        except StaleClaimResolutionError:

            raise

        except Exception:

            raise StaleClaimResolutionError(
                "Execution claim review failed."
            ) from None

    def resolve(
        self,
        review,
        *,
        master_password,
        confirmed=False,
        recovery_request=None,
    ):

        if type(review) is not StaleClaimReview:

            raise StaleClaimResolutionError(
                "Invalid claim review."
            )

        if type(review.report) is not StaleClaimReport:

            raise StaleClaimResolutionError(
                "Invalid claim inspection report."
            )

        try:

            self._review_authenticator.verify(review)

        except ClaimReviewTokenError as error:

            raise StaleClaimResolutionError(
                str(error)
            ) from None
        if confirmed is not True:

            raise StaleClaimResolutionError(
                "Explicit claim resolution confirmation required."
            )

        if not review.can_request_resolution:

            raise StaleClaimResolutionError(
                "This execution claim cannot be resolved."
            )

        classification = review.report.classification

        if classification == StaleClaimClassification.PASSWORD_RECOVERY:

            if type(recovery_request) is not ManualRecoveryRequest:

                raise StaleClaimResolutionError(
                    "A confirmed password recovery request is required."
                )

            if recovery_request.task_id != review.report.task_id:

                raise StaleClaimResolutionError(
                    "Recovery request task identity mismatch."
                )

            try:

                recovery_request.require_confirmation()

            except ManualRecoveryError:

                raise StaleClaimResolutionError(
                    "The password outcome must be confirmed."
                ) from None

        elif recovery_request is not None:

            raise StaleClaimResolutionError(
                "Unexpected password recovery request."
            )

        if not self._vault.is_unlocked:

            raise StaleClaimResolutionError(
                "The vault must be unlocked."
            )

        try:

            with rotation_execution_lock(
                self._journal._path,
                vault=self._vault,
            ) as lease:

                with execution_transaction(
                    self._journal,
                    lease,
                ) as connection:

                    result = self._resolve(
                        connection,
                        lease,
                        review,
                        master_password,
                        recovery_request,
                    )

            return result

        except StaleClaimResolutionError:

            raise

        except Exception:

            raise StaleClaimResolutionError(
                "Claim resolution failed. "
                "Recovery information has been preserved."
            ) from None

    def _resolve(
        self,
        connection,
        lease,
        review,
        master_password,
        recovery_request,
    ):

        epoch, unlocked = self._vault.session_snapshot()

        if (
            not unlocked
            or epoch != review.session_epoch
        ):

            raise StaleClaimResolutionError(
                "The vault session has changed. "
                "Review the claim again."
            )


        if recovery_request is not None:

            require_manual_recovery_authorization(
                self._journal,
                connection,
                lease,
                recovery_request,
                master_password,
            )

        else:

            require_transaction_reauthentication(
                self._journal,
                connection,
                lease,
                master_password,
            )

        # Recheck expiration after master password derivation.
        try:

            self._review_authenticator.verify(review)

        except ClaimReviewTokenError as error:

            raise StaleClaimResolutionError(
                str(error)
            ) from None

        current_fingerprint = (
            fingerprint_database_snapshot(connection)
        )

        if not hmac.compare_digest(
            current_fingerprint,
            review.database_fingerprint,
        ):

            raise StaleClaimResolutionError(
                "Vault records have changed. "
                "Review the claim again."
            )

        current_report = self._inspector._inspect(
            connection,
            lease,
        )

        if current_report != review.report:

            raise StaleClaimResolutionError(
                "Execution claim review is outdated."
            )

        if (
            current_report.classification
            not in ELIGIBLE_CLASSIFICATIONS
        ):

            raise StaleClaimResolutionError(
                "Execution claim is not eligible for resolution."
            )

        key = self._journal._require_key()

        claim_rows = connection.execute(
            """
            SELECT id, encrypted_data
            FROM execution_claims
            """
        ).fetchall()

        if (
            len(claim_rows) != 1
            or claim_rows[0][0] != 1
        ):

            raise StaleClaimResolutionError(
                "Invalid execution claim storage."
            )

        claim_ciphertext = claim_rows[0][1]

        claim = decrypt_claim(
            key,
            claim_ciphertext,
        )

        if claim.execution_id == lease.execution_id:

            raise StaleClaimResolutionError(
                "The current execution cannot be reconciled as stale."
            )

        if (
            claim.task_id != current_report.task_id
            or claim.account_id != current_report.account_id
        ):

            raise StaleClaimResolutionError(
                "Execution claim identity mismatch."
            )

        if not hmac.compare_digest(
            fingerprint_ciphertext(claim_ciphertext),
            current_report.claim_fingerprint,
        ):

            raise StaleClaimResolutionError(
                "Execution claim fingerprint mismatch."
            )

        if read_resolution(
            connection,
            key,
            claim.execution_id,
        ) is not None:

            raise StaleClaimResolutionError(
                "Execution claim has already been resolved."
            )

        original_task_row = connection.execute(
            """
            SELECT id, account_id, risk_score,
                   state, created_at, updated_at
            FROM rotation_tasks
            WHERE id = ?
            """,
            (claim.task_id,),
        ).fetchone()

        task = self._repository._deserialize(
            original_task_row
        )

        if (
            task is None
            or task.account_id != claim.account_id
            or task.state != current_report.state
        ):

            raise StaleClaimResolutionError(
                "Associated rotation task has changed."
            )

        classification = current_report.classification

        # Delete the authenticated stale claim inside
        # the uncommitted protected transaction.
        #
        # Any subsequent failure rolls this back.

        try:

            self._review_authenticator.verify(review)

        except ClaimReviewTokenError as error:

            raise StaleClaimResolutionError(
                str(error)
            ) from None
        deleted = connection.execute(
            """
            DELETE FROM execution_claims
            WHERE id = 1
              AND encrypted_data = ?
            """,
            (claim_ciphertext,),
        )

        if deleted.rowcount != 1:

            raise StaleClaimResolutionError(
                "Execution claim changed unexpectedly."
            )

        require_no_execution_claim(connection)

        password_result = None

        if classification == StaleClaimClassification.PASSWORD_RECOVERY:

            password_result = self._recovery._reconcile(
                connection,
                recovery_request,
            )

            if (
                password_result.state
                != RotationState.MANUALLY_RECONCILED
                or not password_result.recovery_resolved
                or password_result.task_id != claim.task_id
                or password_result.account_id != claim.account_id
            ):

                raise StaleClaimResolutionError(
                    "Password reconciliation result is invalid."
                )

            outcome = (
                ClaimResolutionOutcome.PASSWORD_RECONCILED
            )

            resulting_state = (
                RotationState.MANUALLY_RECONCILED
            )

        elif classification == StaleClaimClassification.PENDING_CANCELLATION:

            self._cancel_pending(
                connection,
                original_task_row,
                task,
            )

            outcome = (
                ClaimResolutionOutcome.PENDING_CANCELLED
            )

            resulting_state = RotationState.CANCELLED

        elif classification == StaleClaimClassification.DEFERRED_REVIEW:

            outcome = (
                ClaimResolutionOutcome.DEFERRED_PRESERVED
            )

            resulting_state = RotationState.DEFERRED

        elif classification == StaleClaimClassification.COMPLETED_REVIEW:

            outcome = (
                ClaimResolutionOutcome.COMPLETED_PRESERVED
            )

            resulting_state = RotationState.COMPLETED

        else:

            raise StaleClaimResolutionError(
                "Unsupported claim resolution."
            )

        final_task_row = connection.execute(
            """
            SELECT id, account_id, risk_score,
                   state, created_at, updated_at
            FROM rotation_tasks
            WHERE id = ?
            """,
            (claim.task_id,),
        ).fetchone()

        final_task = self._repository._deserialize(
            final_task_row
        )

        if (
            final_task is None
            or final_task.account_id != claim.account_id
            or final_task.state != resulting_state
        ):

            raise StaleClaimResolutionError(
                "Final rotation state validation failed."
            )

        if classification in {
            StaleClaimClassification.DEFERRED_REVIEW,
            StaleClaimClassification.COMPLETED_REVIEW,
        }:

            if final_task_row != original_task_row:

                raise StaleClaimResolutionError(
                    "Preserved rotation task was modified."
                )

        if classification != StaleClaimClassification.PASSWORD_RECOVERY:

            credential_row = connection.execute(
                """
                SELECT encrypted_data
                FROM credentials
                WHERE id = ?
                """,
                (claim.account_id,),
            ).fetchone()

            if (
                credential_row is None
                or fingerprint_ciphertext(credential_row[0])
                != current_report.credential_fingerprint
            ):

                raise StaleClaimResolutionError(
                    "Preserved credential was modified."
                )

        history = ClaimResolutionRecord(
            execution_id=claim.execution_id,
            task_id=claim.task_id,
            account_id=claim.account_id,
            claim_fingerprint=(
                current_report.claim_fingerprint
            ),
            outcome=outcome,
            resulting_state=resulting_state,
            resolved_at=max(
                datetime.now(timezone.utc),
                final_task.updated_at,
                claim.created_at,
            ),
        )

        insert_resolution(
            connection,
            key,
            history,
        )

        if read_resolution(
            connection,
            key,
            claim.execution_id,
        ) != history:

            raise StaleClaimResolutionError(
                "Final claim history validation failed."
            )

        require_no_execution_claim(connection)

        unresolved = connection.execute(
            """
            SELECT 1
            FROM recovery_journal
            WHERE task_id = ?
               OR account_id = ?
            """,
            (
                claim.task_id,
                claim.account_id,
            ),
        ).fetchone()

        if unresolved is not None:

            raise StaleClaimResolutionError(
                "Unresolved recovery information remains."
            )

        verify_rotation_integrity(
            connection,
            key,
        )

        return StaleClaimResolutionResult(
            task_id=claim.task_id,
            account_id=claim.account_id,
            outcome=outcome,
            state=resulting_state,
            claim_resolved=True,
            password_recovery=password_result,
        )

    @staticmethod
    def _cancel_pending(
        connection,
        original_row,
        task,
    ):

        if task.state != RotationState.PENDING:

            raise StaleClaimResolutionError(
                "Only pending rotations may be cancelled."
            )

        timestamp = max(
            datetime.now(timezone.utc),
            task.updated_at,
        )

        result = connection.execute(
            """
            UPDATE rotation_tasks
            SET state = ?,
                updated_at = ?
            WHERE id = ?
              AND account_id = ?
              AND risk_score = ?
              AND state = ?
              AND created_at = ?
              AND updated_at = ?
            """,
            (
                RotationState.CANCELLED.value,
                timestamp.isoformat(),
                *original_row,
            ),
        )

        if result.rowcount != 1:

            raise StaleClaimResolutionError(
                "Pending rotation changed unexpectedly."
            )
