import sqlite3

from dataclasses import dataclass
from enum import Enum

from vaultrotate.core.rotation import RotationState

from vaultrotate.core.manual_recovery import (
    RECOVERABLE_STATES,
)

from vaultrotate.security.recovery_crypto import (
    decrypt_recovery,
)

from vaultrotate.storage.execution_claim import (
    decrypt_claim,
)

from vaultrotate.storage.execution_transaction import (
    execution_transaction,
)

from vaultrotate.storage.rotation_lock import (
    rotation_execution_lock,
)

from vaultrotate.storage.credential_guard import (
    table_exists,
)

from vaultrotate.storage.credential_integrity import (
    require_authenticated_credential,
)

from vaultrotate.storage.credential_version import (
    fingerprint_ciphertext,
)

from vaultrotate.storage.rotation_version import (
    RotationVersionStore,
)

from vaultrotate.storage.intervention_guard import (
    require_no_pending_intervention,
)

from vaultrotate.storage.backup_rotation_integrity import (
    verify_rotation_integrity,
)


class StaleClaimInspectionError(RuntimeError):
    pass


class StaleClaimClassification(str, Enum):

    NO_CLAIM = "No execution claim"

    PENDING_CANCELLATION = "Pending cancellation"

    PASSWORD_RECOVERY = "Password recovery required"

    DEFERRED_REVIEW = "Deferred rotation review"

    COMPLETED_REVIEW = "Completed rotation review"

    BLOCKED = "Claim reconciliation blocked"


@dataclass(frozen=True)
class StaleClaimReport:

    classification: StaleClaimClassification

    task_id: str | None = None

    account_id: str | None = None

    state: RotationState | None = None

    claim_fingerprint: str | None = None

    credential_fingerprint: str | None = None

    recovery_fingerprint: str | None = None

    message: str = ""

    @property
    def requires_attention(self):

        return (
            self.classification
            != StaleClaimClassification.NO_CLAIM
        )

    @property
    def is_blocked(self):

        return (
            self.classification
            == StaleClaimClassification.BLOCKED
        )

    @property
    def can_remove_claim(self):

        # Inspection never grants permission
        # to remove a persistent execution claim.

        return False


class StaleClaimInspector:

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

            raise StaleClaimInspectionError(
                "Claim inspection vault session mismatch."
            )

        self._journal = journal

        self._repository = repository

        self._versions = versions

        self._vault = journal._vault

    def inspect(self):

        if not self._vault.is_unlocked:

            raise StaleClaimInspectionError(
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

                    return self._inspect(
                        connection,
                        lease,
                    )

        except Exception:

            return StaleClaimReport(
                classification=(
                    StaleClaimClassification.BLOCKED
                ),
                message=(
                    "Execution ownership or claim integrity "
                    "could not be validated."
                ),
            )

    def _inspect(
        self,
        connection,
        lease,
    ):

        key = self._journal._require_key()

        if not table_exists(
            connection,
            "execution_claims",
        ):

            return self._no_claim()

        rows = connection.execute(
            """
            SELECT id, encrypted_data
            FROM execution_claims
            """
        ).fetchall()

        if not rows:

            return self._no_claim()

        if (
            len(rows) != 1
            or rows[0][0] != 1
        ):

            return self._blocked(
                "Invalid execution claim storage."
            )

        claim_ciphertext = rows[0][1]

        claim = decrypt_claim(
            key,
            claim_ciphertext,
        )

        if claim.execution_id == lease.execution_id:

            return self._blocked(
                "Claim belongs to the current execution."
            )

        row = connection.execute(
            """
            SELECT id, account_id, risk_score,
                   state, created_at, updated_at
            FROM rotation_tasks
            WHERE id = ?
            """,
            (claim.task_id,),
        ).fetchone()

        task = self._repository._deserialize(
            row
        )

        if task is None:

            return self._blocked(
                "Associated rotation task is missing."
            )

        if task.account_id != claim.account_id:

            return self._blocked(
                "Execution claim account identity mismatch."
            )

        if (
            task.created_at.utcoffset() is None
            or task.updated_at.utcoffset() is None
            or task.updated_at < task.created_at
            or claim.created_at < task.created_at
        ):

            return self._blocked(
                "Invalid execution claim timestamps."
            )

        verify_rotation_integrity(
            connection,
            key,
        )

        require_authenticated_credential(
            connection,
            key,
            task.account_id,
        )

        binding = self._versions.read_binding(
            connection,
            task.id,
        )

        if binding is None:

            return self._blocked(
                "Credential version binding is missing."
            )

        if binding.account_id != task.account_id:

            return self._blocked(
                "Credential binding identity mismatch."
            )

        if task.state != RotationState.COMPLETED:

            self._versions.require_current(
                connection,
                task.id,
                task.account_id,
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

            return self._blocked(
                "Associated credential is missing."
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

        recovery_fingerprint = None

        if recovery_rows:

            if len(recovery_rows) != 1:

                return self._blocked(
                    "Multiple recovery records exist."
                )

            recovery = recovery_rows[0]

            if (
                recovery[0] != task.id
                or recovery[1] != task.account_id
            ):

                return self._blocked(
                    "Recovery record identity mismatch."
                )

            decrypt_recovery(
                key,
                task.id,
                task.account_id,
                recovery[2],
            )

            recovery_fingerprint = (
                fingerprint_ciphertext(
                    recovery[2]
                )
            )

        classification = self._classify(
            connection,
            key,
            task,
            bool(recovery_rows),
        )

        if classification == StaleClaimClassification.BLOCKED:

            return self._blocked(
                "Claim and rotation state require "
                "additional reconciliation."
            )

        return StaleClaimReport(
            classification=classification,
            task_id=task.id,
            account_id=task.account_id,
            state=task.state,
            claim_fingerprint=fingerprint_ciphertext(
                claim_ciphertext
            ),
            credential_fingerprint=fingerprint_ciphertext(
                credential_row[0]
            ),
            recovery_fingerprint=recovery_fingerprint,
            message=(
                "Authenticated claim requires explicit "
                "manual reconciliation."
            ),
        )

    @staticmethod
    def _classify(
        connection,
        key,
        task,
        has_recovery,
    ):

        if task.state in RECOVERABLE_STATES:

            if not has_recovery:

                return StaleClaimClassification.BLOCKED

            require_no_pending_intervention(
                connection,
                key,
                task.id,
                task.account_id,
            )

            return (
                StaleClaimClassification.PASSWORD_RECOVERY
            )

        if has_recovery:

            return StaleClaimClassification.BLOCKED

        if task.state == RotationState.PENDING:

            require_no_pending_intervention(
                connection,
                key,
                task.id,
                task.account_id,
            )

            return (
                StaleClaimClassification.PENDING_CANCELLATION
            )

        if task.state == RotationState.DEFERRED:

            # The full integrity verifier has already
            # authenticated the pending intervention.

            return (
                StaleClaimClassification.DEFERRED_REVIEW
            )

        if task.state == RotationState.COMPLETED:

            require_no_pending_intervention(
                connection,
                key,
                task.id,
                task.account_id,
            )

            return (
                StaleClaimClassification.COMPLETED_REVIEW
            )

        return StaleClaimClassification.BLOCKED

    @staticmethod
    def _no_claim():

        return StaleClaimReport(
            classification=(
                StaleClaimClassification.NO_CLAIM
            ),
            message="No outstanding execution claim.",
        )

    @staticmethod
    def _blocked(message):

        return StaleClaimReport(
            classification=(
                StaleClaimClassification.BLOCKED
            ),
            message=message,
        )
