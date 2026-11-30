from vaultrotate.storage.intervention_guard import (
    require_no_pending_intervention,
    InterventionGuardError,
)

from vaultrotate.storage.account_policy_guard import (
    require_stored_account_allowed,
    AccountPolicyGuardError,
)

from vaultrotate.security.account_access_policy import (
    AccountOperation,
)

from vaultrotate.storage.execution_transaction import (
    execution_transaction,
    ExecutionTransactionError,
)

import json
import re

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from vaultrotate.core.rotation import RotationState

from vaultrotate.security.encryption import (
    encrypt,
    decrypt,
)

from vaultrotate.storage.rotation_lock import (
    RotationExecutionLease,
    RotationLockError,
)


class ExecutionClaimError(RuntimeError):
    pass


class ExecutionClaimConflictError(ExecutionClaimError):
    pass


KEY_CONTEXT = b"VaultRotate:execution-claim-key:v1"

CLAIM_AAD = b"VaultRotate:execution-claim-record:v1"


@dataclass(frozen=True)
class ExecutionClaim:

    execution_id: str
    task_id: str
    account_id: str
    created_at: datetime


def validate_identifier(value):

    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > 256
    ):

        raise ExecutionClaimError(
            "Invalid execution claim identifier."
        )


def validate_claim(claim):

    if not isinstance(claim, ExecutionClaim):

        raise ExecutionClaimError(
            "Invalid execution claim."
        )

    if (
        not isinstance(claim.execution_id, str)
        or re.fullmatch(
            r"[0-9a-f]{64}",
            claim.execution_id,
        ) is None
    ):

        raise ExecutionClaimError(
            "Invalid execution identifier."
        )

    validate_identifier(claim.task_id)
    validate_identifier(claim.account_id)

    if (
        not isinstance(claim.created_at, datetime)
        or claim.created_at.tzinfo is None
        or claim.created_at.utcoffset() is None
    ):

        raise ExecutionClaimError(
            "Invalid claim timestamp."
        )


def derive_claim_key(vault_key):

    if (
        not isinstance(vault_key, bytes)
        or len(vault_key) != 32
    ):

        raise ExecutionClaimError(
            "Invalid vault encryption key."
        )

    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=KEY_CONTEXT,
    ).derive(vault_key)


def encrypt_claim(vault_key, claim):

    validate_claim(claim)

    payload = json.dumps(
        {
            "version": 1,
            "execution_id": claim.execution_id,
            "task_id": claim.task_id,
            "account_id": claim.account_id,
            "created_at": claim.created_at.isoformat(),
        },
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")

    return encrypt(
        payload,
        derive_claim_key(vault_key),
        CLAIM_AAD,
    )


def decrypt_claim(vault_key, encrypted_data):

    try:

        if (
            not isinstance(encrypted_data, bytes)
            or not 28 <= len(encrypted_data) <= 8192
        ):

            raise ExecutionClaimError(
                "Invalid encrypted execution claim."
            )

        plaintext = decrypt(
            encrypted_data,
            derive_claim_key(vault_key),
            CLAIM_AAD,
        )

        payload = json.loads(plaintext)

        if not isinstance(payload, dict):

            raise ExecutionClaimError(
                "Invalid claim payload."
            )

        if set(payload) != {
            "version",
            "execution_id",
            "task_id",
            "account_id",
            "created_at",
        }:

            raise ExecutionClaimError(
                "Invalid claim fields."
            )

        if (
            type(payload["version"]) is not int
            or payload["version"] != 1
        ):

            raise ExecutionClaimError(
                "Unsupported claim version."
            )

        claim = ExecutionClaim(
            execution_id=payload["execution_id"],
            task_id=payload["task_id"],
            account_id=payload["account_id"],
            created_at=datetime.fromisoformat(
                payload["created_at"]
            ),
        )

        validate_claim(claim)

        return claim

    except Exception:

        raise ExecutionClaimError(
            "Execution claim authentication failed."
        ) from None


class ExecutionClaimStore:

    def __init__(
        self,
        journal,
        repository,
        versions,
    ):

        if (
            repository._journal is not journal
            or versions._journal is not journal
            or versions._repository is not repository
        ):

            raise ExecutionClaimError(
                "Execution claim vault session mismatch."
            )

        self._journal = journal
        self._repository = repository
        self._versions = versions
        self._vault = journal._vault

    def _require_owner(self, lease):

        if type(lease) is not RotationExecutionLease:

            raise ExecutionClaimError(
                "Valid execution lease required."
            )

        try:

            lease.require_owner(
                self._journal._path,
                vault=self._vault,
            )

        except RotationLockError:

            raise ExecutionClaimError(
                "Execution ownership validation failed."
            ) from None

    @contextmanager
    def _transaction(self, lease):

        try:

            with execution_transaction(
                self._journal,
                lease,
            ) as connection:

                yield connection

        except ExecutionTransactionError:

            raise ExecutionClaimError(
                "Protected execution transaction failed."
            ) from None

    def initialize(self, lease):

        with self._transaction(lease) as connection:

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS
                    execution_claims (
                        id INTEGER PRIMARY KEY
                            CHECK (id = 1),
                        encrypted_data BLOB NOT NULL
                    )
                """
            )

            # Existing claims must authenticate.

            self._read_claim(connection)

    def _read_claim(self, connection):

        row = connection.execute(
            """
            SELECT id, encrypted_data
            FROM execution_claims
            """
        ).fetchall()

        if not row:

            return None

        if (
            len(row) != 1
            or type(row[0][0]) is not int
            or row[0][0] != 1
        ):

            raise ExecutionClaimError(
                "Invalid persistent execution claim storage."
            )

        claim = decrypt_claim(
            self._journal._require_key(),
            row[0][1],
        )

        # Local import prevents a circular module dependency.
        from vaultrotate.storage.claim_history_integrity import (
            require_claim_not_resolved,
        )

        from vaultrotate.storage.claim_resolution_history import (
            ClaimResolutionHistoryError,
        )

        try:

            require_claim_not_resolved(
                connection,
                self._journal._require_key(),
                claim.execution_id,
            )

        except ClaimResolutionHistoryError:

            raise ExecutionClaimError(
                "Execution claim history validation failed."
            ) from None

        return claim

    def _require_task(self, connection, task_id):

        row = connection.execute(
            """
            SELECT id, account_id, risk_score,
                   state, created_at, updated_at
            FROM rotation_tasks
            WHERE id = ?
            """,
            (task_id,),
        ).fetchone()

        task = self._repository._deserialize(row)

        if task is None:

            raise ExecutionClaimError(
                "Associated rotation task is missing."
            )

        return task

    def inspect(self):

        # Read-only inspection intentionally does
        # not grant execution ownership.

        with self._vault._session_lock:

            with self._journal._connection() as connection:

                connection.execute("BEGIN")

                return self._read_claim(connection)

    def acquire(self, lease, task_id):

        validate_identifier(task_id)

        with self._transaction(lease) as connection:

            existing = self._read_claim(connection)

            if existing is not None:

                raise ExecutionClaimConflictError(
                    "Unresolved execution claim exists. "
                    "Reconciliation is required."
                )

            task = self._require_task(
                connection,
                task_id,
            )

            if task.state != RotationState.PENDING:

                raise ExecutionClaimError(
                    "Only pending rotations may "
                    "receive a new execution claim."
                )

            recovery = connection.execute(
                """
                SELECT 1 FROM recovery_journal
                WHERE task_id = ? OR account_id = ?
                """,
                (task.id, task.account_id),
            ).fetchone()

            if recovery is not None:

                raise ExecutionClaimError(
                    "Unresolved recovery information exists."
                )

            try:

                require_no_pending_intervention(
                    connection,
                    self._journal._require_key(),
                    task.id,
                    task.account_id,
                )

            except InterventionGuardError:

                raise ExecutionClaimError(
                    "Authentication intervention requires reconciliation."
                ) from None
            self._versions.require_current(
                connection,
                task.id,
                task.account_id,
            )

            try:
                require_stored_account_allowed(
                    connection,
                    self._journal._require_key(),
                    task.account_id,
                    AccountOperation.CHANGE_PASSWORD,
                )

            except AccountPolicyGuardError:
                raise ExecutionClaimError(
                    "Account automation is not authorized. "
                    "Existing recovery information is preserved."
                ) from None

            from vaultrotate.storage.claim_history_integrity import (
                require_claim_not_resolved,
            )

            from vaultrotate.storage.claim_resolution_history import (
                ClaimResolutionHistoryError,
            )

            try:

                require_claim_not_resolved(
                    connection,
                    self._journal._require_key(),
                    lease.execution_id,
                )

            except ClaimResolutionHistoryError:

                raise ExecutionClaimError(
                    "Execution claim history validation failed."
                ) from None
            # Validate existing histories before issuing a claim.
            from vaultrotate.storage.claim_history_integrity import (
                inspect_claim_history_integrity,
            )

            from vaultrotate.storage.manual_recovery_history_integrity import (
                inspect_manual_history_integrity,
            )

            history_task_rows = connection.execute(
                '''
                SELECT id, account_id, risk_score,
                       state, created_at, updated_at
                FROM rotation_tasks
                '''
            ).fetchall()

            history_tasks = {
                row[0]: self._repository._deserialize(row)
                for row in history_task_rows
            }

            history_key = self._journal._require_key()

            claim_history_report = inspect_claim_history_integrity(
                connection,
                history_key,
                history_tasks,
            )

            manual_history_report = inspect_manual_history_integrity(
                connection,
                history_key,
                history_tasks,
            )

            if not claim_history_report.valid or not manual_history_report.valid:

                raise ExecutionClaimError(
                    "Existing reconciliation history is inconsistent."
                )
            claim = ExecutionClaim(
                execution_id=lease.execution_id,
                task_id=task.id,
                account_id=task.account_id,
                created_at=datetime.now(timezone.utc),
            )

            encrypted_data = encrypt_claim(
                self._journal._require_key(),
                claim,
            )

            connection.execute(
                """
                INSERT INTO execution_claims (
                    id,
                    encrypted_data
                )
                VALUES (1, ?)
                """,
                (encrypted_data,),
            )

        return claim

    def require_current(
        self,
        connection,
        lease,
        task_id,
        account_id,
    ):

        if not connection.in_transaction:

            raise ExecutionClaimError(
                "Claim validation requires "
                "an active transaction."
            )

        self._require_owner(lease)

        validate_identifier(task_id)
        validate_identifier(account_id)

        claim = self._read_claim(connection)

        if claim is None:

            raise ExecutionClaimError(
                "Authenticated execution claim missing."
            )

        if claim.execution_id != lease.execution_id:

            raise ExecutionClaimError(
                "Execution claim ownership mismatch."
            )

        if (
            claim.task_id != task_id
            or claim.account_id != account_id
        ):

            raise ExecutionClaimError(
                "Execution claim identity mismatch."
            )

        task = self._require_task(
            connection,
            task_id,
        )

        if task.account_id != account_id:

            raise ExecutionClaimError(
                "Rotation task identity mismatch."
            )

        return claim

    def resolve(self, lease, task_id):

        validate_identifier(task_id)

        with self._transaction(lease) as connection:

            task = self._require_task(
                connection,
                task_id,
            )

            claim = self.require_current(
                connection,
                lease,
                task.id,
                task.account_id,
            )

            if task.state not in {
                RotationState.COMPLETED,
                RotationState.DEFERRED,
            }:

                raise ExecutionClaimError(
                    "Execution claim cannot be safely resolved."
                )

            recovery = connection.execute(
                """
                SELECT 1 FROM recovery_journal
                WHERE task_id = ? OR account_id = ?
                """,
                (task.id, task.account_id),
            ).fetchone()

            if recovery is not None:

                raise ExecutionClaimError(
                    "Unresolved recovery information exists."
                )

            result = connection.execute(
                """
                DELETE FROM execution_claims
                WHERE id = 1
                """
            )

            if result.rowcount != 1:

                raise ExecutionClaimError(
                    "Execution claim resolution failed."
                )

        return claim
