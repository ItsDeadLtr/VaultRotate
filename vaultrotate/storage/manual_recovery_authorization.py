import hmac
import sqlite3

from pydantic import SecretStr

from vaultrotate.core.manual_recovery import (
    ManualRecoveryError,
    ManualRecoveryRequest,
)

from vaultrotate.security.encryption import (
    derive_key,
    decrypt,
)

from vaultrotate.storage.execution_transaction import (
    require_execution_owner,
    ExecutionTransactionError,
)


def require_manual_recovery_authorization(
    journal,
    connection,
    lease,
    request,
    master_password,
):

    if not isinstance(
        request,
        ManualRecoveryRequest,
    ):

        raise ManualRecoveryError(
            "Invalid manual recovery request."
        )

    request.require_confirmation()


    return require_transaction_reauthentication(
        journal,
        connection,
        lease,
        master_password,
    )


def require_transaction_reauthentication(
    journal,
    connection,
    lease,
    master_password,
):

    if not isinstance(
        connection,
        sqlite3.Connection,
    ):

        raise ManualRecoveryError(
            "Invalid recovery transaction."
        )

    if not connection.in_transaction:

        raise ManualRecoveryError(
            "Manual recovery requires an active transaction."
        )

    if not isinstance(
        master_password,
        SecretStr,
    ):

        raise ManualRecoveryError(
            "Master password authentication is required."
        )

    password = master_password.get_secret_value()

    candidate_key = None

    active_key = None

    verifier = None

    try:

        if not password:

            raise ManualRecoveryError(
                "Master password authentication is required."
            )

        require_execution_owner(
            journal,
            lease,
        )

        vault = journal._vault

        with vault._session_lock:

            epoch = vault.session_epoch

            active_key = journal._require_key()

            if (
                not isinstance(active_key, bytes)
                or len(active_key) != 32
            ):

                raise ManualRecoveryError(
                    "Vault encryption key unavailable."
                )

            rows = connection.execute(
                """
                SELECT name, value
                FROM metadata
                WHERE name IN ('salt', 'verifier')
                """
            ).fetchall()

            metadata = dict(rows)

            salt = metadata.get("salt")

            encrypted_verifier = metadata.get(
                "verifier"
            )

            if (
                len(rows) != 2
                or not isinstance(salt, bytes)
                or len(salt) != 32
                or not isinstance(
                    encrypted_verifier,
                    bytes,
                )
                or len(encrypted_verifier)
                != 28 + len(vault.VERIFIER)
            ):

                raise ManualRecoveryError(
                    "Vault authentication metadata is invalid."
                )

            candidate_key = derive_key(
                password,
                salt,
            )

            if not hmac.compare_digest(
                candidate_key,
                active_key,
            ):

                raise ManualRecoveryError(
                    "Master password authentication failed."
                )

            verifier = decrypt(
                encrypted_verifier,
                candidate_key,
                vault.AAD,
            )

            if not hmac.compare_digest(
                verifier,
                vault.VERIFIER,
            ):

                raise ManualRecoveryError(
                    "Master password authentication failed."
                )

            if not vault.is_current_session(epoch):

                raise ManualRecoveryError(
                    "Vault session changed during authorization."
                )

            require_execution_owner(
                journal,
                lease,
            )

            if not connection.in_transaction:

                raise ManualRecoveryError(
                    "Recovery transaction is no longer active."
                )

    except ManualRecoveryError:

        raise

    except ExecutionTransactionError:

        raise ManualRecoveryError(
            "Recovery execution ownership could not be verified."
        ) from None

    except Exception:

        raise ManualRecoveryError(
            "Manual recovery authentication failed."
        ) from None

    finally:

        password = None

        candidate_key = None

        active_key = None

        verifier = None
