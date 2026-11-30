import hmac

from vaultrotate.core.manual_recovery_review import (
    ManualRecoveryReview,
)

from vaultrotate.security.claim_review_token import (
    ClaimReviewAuthenticator,
    ClaimReviewTokenError,
)

from vaultrotate.storage.database_snapshot import (
    fingerprint_database_snapshot,
    DatabaseSnapshotError,
)

from vaultrotate.storage.claim_history_integrity import (
    inspect_claim_history_integrity,
)

import sqlite3

from dataclasses import replace
from datetime import datetime, timezone

from vaultrotate.core.models import Credential

from vaultrotate.core.rotation import RotationState

from vaultrotate.core.manual_recovery import (
    ManualRecoveryError,
    ManualRecoveryOutcome,
    ManualRecoveryRequest,
    ManualRecoveryResult,
    RECOVERABLE_STATES,
)

from vaultrotate.security.encryption import (
    encrypt,
    decrypt,
)

from vaultrotate.security.recovery_crypto import (
    decrypt_recovery,
    RecoveryCryptoError,
)

from vaultrotate.security.account_access_policy import (
    AccountOperation,
)

from vaultrotate.storage.credentials import (
    CredentialStore,
)

from vaultrotate.storage.account_policy_guard import (
    evaluate_stored_account,
    AccountPolicyGuardError,
)

from vaultrotate.storage.credential_version import (
    fingerprint_ciphertext,
    CredentialVersionError,
)

from vaultrotate.storage.rotation_version import (
    RotationVersionStore,
    RotationVersionError,
)

from vaultrotate.storage.rotation_repository import (
    RotationRepositoryError,
)

from vaultrotate.storage.rotation_lock import (
    rotation_execution_lock,
    RotationLockError,
)

from vaultrotate.storage.execution_transaction import (
    execution_transaction,
    ExecutionTransactionError,
)

from vaultrotate.storage.cancellation_guard import (
    require_no_execution_claim,
    CancellationGuardError,
)

from vaultrotate.storage.intervention_guard import (
    require_no_pending_intervention,
    InterventionGuardError,
)

from vaultrotate.storage.intervention_integrity import (
    inspect_intervention_integrity,
)

from vaultrotate.storage.manual_recovery_authorization import (
    require_manual_recovery_authorization,
)

from vaultrotate.storage.manual_recovery_history import (
    ManualRecoveryHistoryRecord,
    ManualRecoveryHistoryError,
    insert_history,
    read_history,
)

from vaultrotate.storage.manual_recovery_history_integrity import (
    inspect_manual_history_integrity,
)


class ManualRecoveryController:

    def __init__(
        self,
        journal,
        repository,
        versions,
    ):

        if (
            repository._journal is not journal
            or not isinstance(
                versions,
                RotationVersionStore,
            )
            or versions._journal is not journal
            or versions._repository is not repository
        ):

            raise ManualRecoveryError(
                "Manual recovery vault session mismatch."
            )

        self._journal = journal

        self._repository = repository

        self._versions = versions

        self._vault = journal._vault

        self._review_authenticator = ClaimReviewAuthenticator()

        self._store = CredentialStore(
            self._vault
        )

    def reconcile(
        self,
        request,
        *,
        master_password,
        review,
    ):

        if type(request) is not ManualRecoveryRequest:

            raise ManualRecoveryError(
                "Invalid manual recovery request."
            )

        request.require_confirmation()

        if not self._vault.is_unlocked:

            raise ManualRecoveryError(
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

                    require_manual_recovery_authorization(
                        self._journal,
                        connection,
                        lease,
                        request,
                        master_password,
                    )

                    self._require_valid_review(
                        connection,
                        request,
                        review,
                    )
                    result = self._reconcile(
                        connection,
                        request,
                    )

            return result

        except ManualRecoveryError:

            raise

        except (
            CancellationGuardError,
            InterventionGuardError,
        ) as error:

            raise ManualRecoveryError(
                str(error)
            ) from None

        except (
            RotationLockError,
            ExecutionTransactionError,
            RotationRepositoryError,
            RotationVersionError,
            CredentialVersionError,
            AccountPolicyGuardError,
            RecoveryCryptoError,
            ManualRecoveryHistoryError,
            DatabaseSnapshotError,
            sqlite3.Error,
        ):

            raise ManualRecoveryError(
                "Manual recovery validation failed. "
                "Recovery information has been preserved."
            ) from None


    def review(self, task_id):

        if (
            not isinstance(task_id, str)
            or not task_id.strip()
            or len(task_id) > 256
        ):

            raise ManualRecoveryError(
                "Invalid recovery task identifier."
            )

        if not self._vault.is_unlocked:

            raise ManualRecoveryError(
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

                    connection.execute(
                        "PRAGMA query_only = ON"
                    )

                    review = self._build_review(
                        connection,
                        task_id,
                    )

                    return self._review_authenticator.issue(
                        review
                    )

        except ManualRecoveryError:

            raise

        except (
            CancellationGuardError,
            InterventionGuardError,
        ) as error:

            raise ManualRecoveryError(
                str(error)
            ) from None

        except Exception:

            raise ManualRecoveryError(
                "Manual recovery review failed. "
                "Recovery information has been preserved."
            ) from None

    def _build_review(self, connection, task_id):

        key = self._journal._require_key()

        require_no_execution_claim(connection)

        _, tasks = self._load_tasks(connection)

        task = tasks.get(task_id)

        if task is None:

            raise ManualRecoveryError(
                "Recovery rotation task not found."
            )

        if task.state not in RECOVERABLE_STATES:

            raise ManualRecoveryError(
                "Rotation state does not permit "
                "manual recovery."
            )

        if (
            task.created_at.utcoffset() is None
            or task.updated_at.utcoffset() is None
            or task.updated_at < task.created_at
        ):

            raise ManualRecoveryError(
                "Invalid rotation timestamps."
            )

        self._validate_integrity(
            connection,
            key,
            tasks,
        )

        require_no_pending_intervention(
            connection,
            key,
            task.id,
            task.account_id,
        )

        decision = evaluate_stored_account(
            connection,
            key,
            task.account_id,
            AccountOperation.CHANGE_PASSWORD,
        )

        if decision.allowed or decision.reason is None:

            raise ManualRecoveryError(
                "Manual recovery account policy "
                "could not be validated."
            )

        self._versions.require_current(
            connection,
            task.id,
            task.account_id,
        )

        recovery_rows = connection.execute(
            """
            SELECT task_id, account_id, encrypted_data
            FROM recovery_journal
            WHERE task_id = ?
               OR account_id = ?
            """,
            (task.id, task.account_id),
        ).fetchall()

        if len(recovery_rows) != 1:

            raise ManualRecoveryError(
                "Expected exactly one recovery record."
            )

        recovery_row = recovery_rows[0]

        if (
            recovery_row[0] != task.id
            or recovery_row[1] != task.account_id
        ):

            raise ManualRecoveryError(
                "Recovery record identity mismatch."
            )

        decrypt_recovery(
            key,
            task.id,
            task.account_id,
            recovery_row[2],
        )

        credential_row = connection.execute(
            """
            SELECT encrypted_data
            FROM credentials
            WHERE id = ?
            """,
            (task.account_id,),
        ).fetchone()

        if credential_row is None:

            raise ManualRecoveryError(
                "Original credential is missing."
            )

        epoch, unlocked = self._vault.session_snapshot()

        if not unlocked:

            raise ManualRecoveryError(
                "The vault must be unlocked."
            )

        return ManualRecoveryReview(
            task_id=task.id,
            account_id=task.account_id,
            state=task.state,
            credential_fingerprint=fingerprint_ciphertext(
                credential_row[0]
            ),
            recovery_fingerprint=fingerprint_ciphertext(
                recovery_row[2]
            ),
            database_fingerprint=fingerprint_database_snapshot(
                connection
            ),
            session_epoch=epoch,
        )

    def _require_valid_review(
        self,
        connection,
        request,
        review,
    ):

        if type(review) is not ManualRecoveryReview:

            raise ManualRecoveryError(
                "Authenticated recovery review required."
            )

        try:

            self._review_authenticator.verify(
                review
            )

        except ClaimReviewTokenError as error:

            raise ManualRecoveryError(
                str(error)
            ) from None

        if request.task_id != review.task_id:

            raise ManualRecoveryError(
                "Recovery review task identity mismatch."
            )

        if not self._vault.is_current_session(
            review.session_epoch
        ):

            raise ManualRecoveryError(
                "Vault session has changed. "
                "Review the recovery records again."
            )

        current = self._build_review(
            connection,
            request.task_id,
        )

        if not hmac.compare_digest(
            current.database_fingerprint,
            review.database_fingerprint,
        ):

            raise ManualRecoveryError(
                "Vault records have changed. "
                "Review the recovery records again."
            )

        expected = replace(
            review,
            issued_at_ns=0,
            expires_at_ns=0,
            authentication_tag="",
        )

        if current != expected:

            raise ManualRecoveryError(
                "Recovery review is outdated."
            )

        try:

            self._review_authenticator.verify(
                review
            )

        except ClaimReviewTokenError as error:

            raise ManualRecoveryError(
                str(error)
            ) from None


    def _load_tasks(self, connection):

        rows = connection.execute(
            """
            SELECT id, account_id, risk_score,
                   state, created_at, updated_at
            FROM rotation_tasks
            """
        ).fetchall()

        tasks = {
            row[0]: self._repository._deserialize(row)
            for row in rows
        }

        return rows, tasks

    def _validate_integrity(
        self,
        connection,
        key,
        tasks,
    ):

        interventions = inspect_intervention_integrity(
            connection,
            key,
            tasks,
        )

        if not interventions.valid:

            raise ManualRecoveryError(
                "Intervention consistency check failed."
            )

        history = inspect_manual_history_integrity(
            connection,
            key,
            tasks,
        )

        if not history.valid:

            raise ManualRecoveryError(
                "Manual recovery history consistency "
                "check failed."
            )


        claim_history = inspect_claim_history_integrity(
            connection,
            key,
            tasks,
        )

        if not claim_history.valid:

            raise ManualRecoveryError(
                "Execution claim history consistency check failed."
            )

    def _reconcile(
        self,
        connection,
        request,
    ):

        key = self._journal._require_key()

        require_no_execution_claim(
            connection
        )

        task_rows, tasks = self._load_tasks(
            connection
        )

        task = tasks.get(
            request.task_id
        )

        if task is None:

            raise ManualRecoveryError(
                "Recovery rotation task not found."
            )

        if task.state not in RECOVERABLE_STATES:

            raise ManualRecoveryError(
                "Rotation state does not permit "
                "manual recovery."
            )

        if (
            task.created_at.utcoffset() is None
            or task.updated_at.utcoffset() is None
            or task.updated_at < task.created_at
        ):

            raise ManualRecoveryError(
                "Invalid rotation timestamps."
            )

        self._validate_integrity(
            connection,
            key,
            tasks,
        )

        require_no_pending_intervention(
            connection,
            key,
            task.id,
            task.account_id,
        )

        decision = evaluate_stored_account(
            connection,
            key,
            task.account_id,
            AccountOperation.CHANGE_PASSWORD,
        )

        if decision.allowed:

            raise ManualRecoveryError(
                "This recovery workflow is reserved "
                "for accounts denied automated rotation."
            )

        if decision.reason is None:

            raise ManualRecoveryError(
                "Account restriction could not be verified."
            )

        self._versions.require_current(
            connection,
            task.id,
            task.account_id,
        )

        if read_history(
            connection,
            key,
            task.id,
        ) is not None:

            raise ManualRecoveryError(
                "Reconciliation history already exists."
            )

        recovery_rows = connection.execute(
            """
            SELECT task_id, account_id, encrypted_data
            FROM recovery_journal
            WHERE task_id = ?
               OR account_id = ?
            """,
            (
                task.id,
                task.account_id,
            ),
        ).fetchall()

        if len(recovery_rows) != 1:

            raise ManualRecoveryError(
                "Expected exactly one recovery record."
            )

        recovery_row = recovery_rows[0]

        if (
            recovery_row[0] != task.id
            or recovery_row[1] != task.account_id
        ):

            raise ManualRecoveryError(
                "Recovery record identity mismatch."
            )

        record = decrypt_recovery(
            key,
            task.id,
            task.account_id,
            recovery_row[2],
        )

        credential_row = connection.execute(
            """
            SELECT encrypted_data
            FROM credentials
            WHERE id = ?
            """,
            (task.account_id,),
        ).fetchone()

        if credential_row is None:

            raise ManualRecoveryError(
                "Original credential is missing."
            )

        original_ciphertext = credential_row[0]

        aad = self._store._aad(
            task.account_id
        )

        plaintext = None

        try:

            plaintext = decrypt(
                original_ciphertext,
                key,
                aad,
            )

            credential = Credential.model_validate_json(
                plaintext
            )

        except Exception:

            raise ManualRecoveryError(
                "Original credential authentication failed."
            ) from None

        finally:

            plaintext = None

        if credential.id != task.account_id:

            raise ManualRecoveryError(
                "Credential identity mismatch."
            )

        if credential.updated_at.utcoffset() is None:

            raise ManualRecoveryError(
                "Invalid credential timestamp."
            )

        original_fingerprint = fingerprint_ciphertext(
            original_ciphertext
        )

        recovery_fingerprint = fingerprint_ciphertext(
            recovery_row[2]
        )

        selected_password = self._select_password(
            request,
            credential,
            record,
        )

        credential_updated = (
            selected_password.get_secret_value()
            != credential.password.get_secret_value()
        )

        timestamp = max(
            datetime.now(timezone.utc),
            task.updated_at,
            credential.updated_at,
        )

        resulting_ciphertext = original_ciphertext

        if credential_updated:

            updated_credential = credential.model_copy(
                update={
                    "password": selected_password,
                    "updated_at": timestamp,
                }
            )

            serialized = None

            try:

                serialized = self._store._serialize(
                    updated_credential
                )

                resulting_ciphertext = encrypt(
                    serialized,
                    key,
                    aad,
                )

            except Exception:

                raise ManualRecoveryError(
                    "Credential encryption failed."
                ) from None

            finally:

                serialized = None

            result = connection.execute(
                """
                UPDATE credentials
                SET encrypted_data = ?
                WHERE id = ?
                  AND encrypted_data = ?
                """,
                (
                    resulting_ciphertext,
                    task.account_id,
                    original_ciphertext,
                ),
            )

            if result.rowcount != 1:

                raise ManualRecoveryError(
                    "Credential changed unexpectedly."
                )

        resulting_fingerprint = fingerprint_ciphertext(
            resulting_ciphertext
        )

        updated_task = replace(
            task,
            state=RotationState.MANUALLY_RECONCILED,
            updated_at=timestamp,
        )

        original_task_row = next(
            row
            for row in task_rows
            if row[0] == task.id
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
                updated_task.state.value,
                timestamp.isoformat(),
                original_task_row[0],
                original_task_row[1],
                original_task_row[2],
                original_task_row[3],
                original_task_row[4],
                original_task_row[5],
            ),
        )

        if result.rowcount != 1:

            raise ManualRecoveryError(
                "Rotation state changed unexpectedly."
            )

        result = connection.execute(
            """
            DELETE FROM recovery_journal
            WHERE task_id = ?
              AND account_id = ?
              AND encrypted_data = ?
            """,
            (
                task.id,
                task.account_id,
                recovery_row[2],
            ),
        )

        if result.rowcount != 1:

            raise ManualRecoveryError(
                "Recovery record changed unexpectedly."
            )

        history_record = ManualRecoveryHistoryRecord(
            task_id=task.id,
            account_id=task.account_id,
            outcome=request.outcome,
            previous_state=task.state,
            original_fingerprint=original_fingerprint,
            resulting_fingerprint=resulting_fingerprint,
            recovery_fingerprint=recovery_fingerprint,
            credential_updated=credential_updated,
            reconciled_at=timestamp,
        )

        insert_history(
            connection,
            key,
            history_record,
        )

        _, final_tasks = self._load_tasks(
            connection
        )

        self._validate_integrity(
            connection,
            key,
            final_tasks,
        )

        self._validate_final_state(
            connection,
            key,
            updated_task,
            history_record,
            resulting_ciphertext,
        )

        require_no_execution_claim(
            connection
        )

        return ManualRecoveryResult(
            task_id=task.id,
            account_id=task.account_id,
            outcome=request.outcome,
            state=RotationState.MANUALLY_RECONCILED,
            credential_updated=credential_updated,
            recovery_resolved=True,
        )

    @staticmethod
    def _select_password(
        request,
        credential,
        recovery,
    ):

        if (
            request.outcome
            == ManualRecoveryOutcome.ORIGINAL_CONFIRMED
        ):

            return credential.password

        if (
            request.outcome
            == ManualRecoveryOutcome.REPLACEMENT_CONFIRMED
        ):

            return recovery.replacement_password

        if (
            request.outcome
            == ManualRecoveryOutcome.MANUALLY_RESET
        ):

            return request.new_password

        raise ManualRecoveryError(
            "Password outcome has not been confirmed."
        )

    def _validate_final_state(
        self,
        connection,
        key,
        expected_task,
        expected_history,
        expected_ciphertext,
    ):

        row = connection.execute(
            """
            SELECT id, account_id, risk_score,
                   state, created_at, updated_at
            FROM rotation_tasks
            WHERE id = ?
            """,
            (expected_task.id,),
        ).fetchone()

        task = self._repository._deserialize(
            row
        )

        if task != expected_task:

            raise ManualRecoveryError(
                "Final rotation state validation failed."
            )

        credential = connection.execute(
            """
            SELECT encrypted_data
            FROM credentials
            WHERE id = ?
            """,
            (expected_task.account_id,),
        ).fetchone()

        if (
            credential is None
            or credential[0] != expected_ciphertext
        ):

            raise ManualRecoveryError(
                "Final credential validation failed."
            )

        recovery = connection.execute(
            """
            SELECT 1
            FROM recovery_journal
            WHERE task_id = ?
               OR account_id = ?
            """,
            (
                expected_task.id,
                expected_task.account_id,
            ),
        ).fetchone()

        if recovery is not None:

            raise ManualRecoveryError(
                "Unresolved recovery information remains."
            )

        history = read_history(
            connection,
            key,
            expected_task.id,
        )

        if history != expected_history:

            raise ManualRecoveryError(
                "Final reconciliation history "
                "validation failed."
            )
