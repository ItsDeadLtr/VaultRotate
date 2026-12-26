from vaultrotate.storage.credential_guard import table_exists

from vaultrotate.storage.claim_resolution_history import (
    initialize_claim_history,
)

from vaultrotate.storage.manual_recovery_history import (
    initialize_history,
)

from vaultrotate.storage.account_policy_guard import (
    require_stored_account_allowed,
    AccountPolicyGuardError,
    AccountAutomationDeniedError,
)

from vaultrotate.security.account_access_policy import (
    AccountOperation,
)

from vaultrotate.storage.rotation_state_guard import (
    require_generic_transition_allowed,
    RotationStateGuardError,
)

from vaultrotate.storage.intervention_guard import (
    require_no_pending_intervention,
    InterventionGuardError,
)

import sqlite3

from datetime import datetime

from vaultrotate.core.rotation import (
    RotationTask,
    RotationState,
    TERMINAL_STATES,
    transition,
)


class RotationRepositoryError(RuntimeError):
    pass


class RotationAdmissionError(RotationRepositoryError):
    pass


class RotationRepository:

    def __init__(self, journal):
        self._journal = journal

    def initialize(self):
        with self._journal._connection() as connection:

            connection.execute("BEGIN IMMEDIATE")

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS rotation_tasks (
                    id TEXT PRIMARY KEY NOT NULL,
                    account_id TEXT NOT NULL,
                    risk_score INTEGER NOT NULL
                        CHECK (risk_score BETWEEN 0 AND 100),
                    state TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )

            connection.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS
                    unique_active_rotation_account_v2
                ON rotation_tasks(account_id)
                WHERE state NOT IN (
                    'Manually reconciled',
                    'Rotation completed',
                    'Cancelled',
                    'Failed'
                )
                """
            )

            connection.execute(
                "DROP INDEX IF EXISTS "
                "unique_active_rotation_account"
            )

            initialize_history(connection)
            initialize_claim_history(connection)

    @staticmethod
    def _deserialize(row):
        if row is None:
            return None

        try:
            return RotationTask(
                id=row[0],
                account_id=row[1],
                risk_score=row[2],
                state=RotationState(row[3]),
                created_at=datetime.fromisoformat(row[4]),
                updated_at=datetime.fromisoformat(row[5]),
            )

        except (ValueError, TypeError):
            raise RotationRepositoryError(
                "Invalid persisted rotation task."
            ) from None

    def add(self, task):
        if task.state != RotationState.PENDING:
            raise RotationRepositoryError(
                "New rotation tasks must be pending."
            )

        try:
            with self._journal._connection() as connection:

                connection.execute("BEGIN IMMEDIATE")

                try:

                    require_stored_account_allowed(
                        connection,
                        self._journal._require_key(),
                        task.account_id,
                        AccountOperation.CHANGE_PASSWORD,
                    )

                except AccountAutomationDeniedError as error:

                    raise RotationAdmissionError(
                        str(error)
                    ) from None

                except AccountPolicyGuardError:

                    raise RotationRepositoryError(
                        "Account policy validation failed."
                    ) from None


                if table_exists(connection, "manual_rotation_pending") and connection.execute(
                    "SELECT 1 FROM manual_rotation_pending WHERE account_id = ?", (task.account_id,)
                ).fetchone():
                    raise RotationRepositoryError("Resolve the staged manual password before automation.")

                recovery = connection.execute(
                    """
                    SELECT 1 FROM recovery_journal
                    WHERE account_id = ?
                    """,
                    (task.account_id,),
                ).fetchone()

                if recovery is not None:
                    raise RotationRepositoryError(
                        "Unresolved recovery record exists."
                    )

                connection.execute(
                    """
                    INSERT INTO rotation_tasks (
                        id,
                        account_id,
                        risk_score,
                        state,
                        created_at,
                        updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        task.id,
                        task.account_id,
                        task.risk_score,
                        task.state.value,
                        task.created_at.isoformat(),
                        task.updated_at.isoformat(),
                    ),
                )

        except sqlite3.IntegrityError:
            raise RotationRepositoryError(
                "Duplicate or invalid rotation task."
            ) from None

        return task

    def get(self, task_id):
        with self._journal._connection() as connection:

            row = connection.execute(
                """
                SELECT id, account_id, risk_score,
                       state, created_at, updated_at
                FROM rotation_tasks
                WHERE id = ?
                """,
                (task_id,),
            ).fetchone()

        return self._deserialize(row)

    def list_tasks(self):
        with self._journal._connection() as connection:

            rows = connection.execute(
                """
                SELECT id, account_id, risk_score,
                       state, created_at, updated_at
                FROM rotation_tasks
                ORDER BY risk_score DESC,
                         created_at ASC,
                         id ASC
                """
            ).fetchall()

        return tuple(
            self._deserialize(row)
            for row in rows
        )

    def _partition_pending_tasks(self):

        eligible = []
        blocked = []

        with self._journal._vault._session_lock:

            with self._journal._connection() as connection:

                connection.execute("BEGIN")

                rows = connection.execute(
                    '''
                    SELECT id, account_id, risk_score,
                           state, created_at, updated_at
                    FROM rotation_tasks
                    WHERE state = ?
                    ORDER BY risk_score DESC,
                             created_at ASC,
                             id ASC
                    ''',
                    (RotationState.PENDING.value,),
                ).fetchall()

                key = self._journal._require_key()

                for row in rows:

                    task = self._deserialize(row)

                    try:

                        require_stored_account_allowed(
                            connection,
                            key,
                            task.account_id,
                            AccountOperation.CHANGE_PASSWORD,
                        )

                    except AccountAutomationDeniedError as error:

                        blocked.append(
                            (task, str(error))
                        )

                        continue

                    except AccountPolicyGuardError:

                        raise RotationRepositoryError(
                            "Pending account policy "
                            "validation failed."
                        ) from None

                    eligible.append(task)

        return tuple(eligible), tuple(blocked)

    def pending_tasks(self):

        eligible, _ = self._partition_pending_tasks()

        return eligible

    def blocked_pending_tasks(self):

        _, blocked = self._partition_pending_tasks()

        return blocked

    def count(self):
        with self._journal._connection() as connection:

            row = connection.execute(
                "SELECT COUNT(*) FROM rotation_tasks"
            ).fetchone()

        return row[0]

    def active_for_account(self, account_id):
        for task in self.list_tasks():

            if (
                task.account_id == account_id
                and task.state not in TERMINAL_STATES
            ):
                return task

        return None

    def update(self, previous, updated):
        if (
            previous.id != updated.id
            or previous.account_id != updated.account_id
            or previous.created_at != updated.created_at
            or previous.risk_score != updated.risk_score
        ):
            raise RotationRepositoryError(
                "Rotation task identity cannot change."
            )

        if updated.updated_at < previous.updated_at:
            raise RotationRepositoryError(
                "Invalid rotation timestamp."
            )

        # Validate the state transition independently.
        if (
            previous.state == RotationState.DEFERRED
            or updated.state == RotationState.DEFERRED
        ):

            raise RotationRepositoryError(
                "Deferred rotations require an atomic "
                "authentication intervention operation."
            )

        transition(previous, updated.state)

        with self._journal._connection() as connection:

            connection.execute("BEGIN IMMEDIATE")

            try:

                require_no_pending_intervention(
                    connection,
                    self._journal._require_key(),
                    previous.id,
                    previous.account_id,
                )

            except InterventionGuardError as error:

                raise RotationRepositoryError(
                    str(error)
                ) from None

            try:

                require_generic_transition_allowed(
                    connection,
                    previous,
                    updated,
                )

            except RotationStateGuardError as error:

                raise RotationRepositoryError(
                    str(error)
                ) from None

            result = connection.execute(
                """
                UPDATE rotation_tasks
                SET state = ?,
                    updated_at = ?
                WHERE id = ?
                  AND account_id = ?
                  AND state = ?
                  AND updated_at = ?
                  AND risk_score = ?
                  AND created_at = ?
                """,
                (
                    updated.state.value,
                    updated.updated_at.isoformat(),
                    previous.id,
                    previous.account_id,
                    previous.state.value,
                    previous.updated_at.isoformat(),
                    previous.risk_score,
                    previous.created_at.isoformat(),
                ),
            )

            if result.rowcount != 1:
                raise RotationRepositoryError(
                    "Rotation task changed or is missing."
                )

        return updated
