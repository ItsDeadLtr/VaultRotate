from vaultrotate.core.models import Credential

from vaultrotate.security.encryption import decrypt

from vaultrotate.security.account_access_policy import (
    AccountAccessPolicy,
    AccountOperation,
    AccountAccessPolicyError,
)


class AccountPolicyGuardError(RuntimeError):
    pass


class AccountAutomationDeniedError(
    AccountPolicyGuardError
):

    def __init__(self, decision):

        self.decision = decision

        super().__init__(
            decision.reason.value
        )


def evaluate_stored_account(
    connection,
    vault_key,
    account_id,
    operation,
):

    if not connection.in_transaction:

        raise AccountPolicyGuardError(
            "Account policy validation requires "
            "an active transaction."
        )

    if (
        not isinstance(vault_key, bytes)
        or len(vault_key) != 32
    ):

        raise AccountPolicyGuardError(
            "Invalid vault encryption key."
        )

    if (
        not isinstance(account_id, str)
        or not account_id.strip()
        or len(account_id) > 256
    ):

        raise AccountPolicyGuardError(
            "Invalid account identifier."
        )

    if not isinstance(operation, AccountOperation):

        raise AccountPolicyGuardError(
            "Invalid account operation."
        )

    row = connection.execute(
        """
        SELECT encrypted_data
        FROM credentials
        WHERE id = ?
        """,
        (account_id,),
    ).fetchone()

    if row is None:

        raise AccountPolicyGuardError(
            "Associated credential is missing."
        )

    plaintext = None
    credential = None

    try:

        plaintext = decrypt(
            row[0],
            vault_key,
            (
                f"VaultRotate-Credential-v1:{account_id}"
            ).encode("utf-8"),
        )

        credential = Credential.model_validate_json(
            plaintext
        )

        if credential.id != account_id:

            raise AccountPolicyGuardError(
                "Credential identity mismatch."
            )

    except AccountPolicyGuardError:

        raise

    except Exception:

        raise AccountPolicyGuardError(
            "Credential authentication failed."
        ) from None

    try:

        return AccountAccessPolicy().evaluate(
            credential.url,
            operation,
            category=credential.category,
            user_restricted=credential.manual_only,
        )

    except AccountAccessPolicyError:

        raise AccountPolicyGuardError(
            "Account access policy validation failed."
        ) from None

    finally:

        plaintext = None
        credential = None


def require_stored_account_allowed(
    connection,
    vault_key,
    account_id,
    operation,
):

    decision = evaluate_stored_account(
        connection,
        vault_key,
        account_id,
        operation,
    )

    if not decision.allowed:

        raise AccountAutomationDeniedError(
            decision
        )

    return decision
