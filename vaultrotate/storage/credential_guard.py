from dataclasses import dataclass
from enum import Enum


class CredentialGuardError(RuntimeError):
    pass


class ProtectionReason(str, Enum):

    ACTIVE_ROTATION = "Active password rotation"

    PENDING_RECOVERY = "Unresolved recovery record"

    MANUAL_ROTATION = "Unresolved manual password change"


@dataclass(frozen=True)
class CredentialProtection:

    account_id: str
    reasons: tuple[ProtectionReason, ...]

    @property
    def is_protected(self):
        return bool(self.reasons)

    @property
    def can_edit(self):
        return not self.is_protected

    @property
    def can_delete(self):
        return not self.is_protected


def table_exists(connection, table_name):

    row = connection.execute(
        """
        SELECT 1
        FROM sqlite_master
        WHERE type = 'table'
          AND name = ?
        """,
        (table_name,),
    ).fetchone()

    return row is not None


def inspect_protection(connection, account_id):

    account_id = str(account_id)

    reasons = []

    if table_exists(connection, "rotation_tasks"):

        active = connection.execute(
            """
            SELECT 1
            FROM rotation_tasks
            WHERE account_id = ?
              AND state NOT IN (
                  'Manually reconciled',
                  'Rotation completed',
                  'Cancelled',
                  'Failed'
              )
            LIMIT 1
            """,
            (account_id,),
        ).fetchone()

        if active is not None:
            reasons.append(
                ProtectionReason.ACTIVE_ROTATION
            )

    if table_exists(connection, "recovery_journal"):

        recovery = connection.execute(
            """
            SELECT 1
            FROM recovery_journal
            WHERE account_id = ?
            LIMIT 1
            """,
            (account_id,),
        ).fetchone()

        if recovery is not None:
            reasons.append(
                ProtectionReason.PENDING_RECOVERY
            )

    if table_exists(connection, "manual_rotation_pending"):
        pending = connection.execute(
            "SELECT 1 FROM manual_rotation_pending WHERE account_id = ?", (account_id,)
        ).fetchone()
        if pending:
            reasons.append(ProtectionReason.MANUAL_ROTATION)

    return CredentialProtection(
        account_id=account_id,
        reasons=tuple(reasons),
    )


def require_mutation_allowed(
    connection,
    account_id,
):

    if not connection.in_transaction:
        raise CredentialGuardError(
            "Credential protection must be checked "
            "inside a transaction."
        )

    protection = inspect_protection(
        connection,
        account_id,
    )

    if protection.is_protected:

        reasons = ", ".join(
            reason.value
            for reason in protection.reasons
        )

        raise CredentialGuardError(
            "Credential modification blocked: "
            + reasons
        )

    return protection
