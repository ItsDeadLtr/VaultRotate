from vaultrotate.core.models import Credential

from vaultrotate.security.encryption import decrypt

from vaultrotate.storage.credential_version import (
    CredentialVersionError,
)


def require_authenticated_credential(
    connection,
    key,
    account_id,
):

    if not connection.in_transaction:

        raise CredentialVersionError(
            "Credential authentication requires "
            "an active transaction."
        )

    if (
        not isinstance(account_id, str)
        or not account_id.strip()
    ):

        raise CredentialVersionError(
            "Invalid credential identifier."
        )

    if not isinstance(key, bytes) or len(key) != 32:

        raise CredentialVersionError(
            "Invalid vault encryption key."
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

        raise CredentialVersionError(
            "Original credential is missing."
        )

    plaintext = None
    credential = None

    try:

        aad = (
            f"VaultRotate-Credential-v1:{account_id}"
        ).encode("utf-8")

        plaintext = decrypt(
            row[0],
            key,
            aad,
        )

        credential = Credential.model_validate_json(
            plaintext
        )

        if credential.id != account_id:

            raise CredentialVersionError(
                "Credential identity mismatch."
            )

    except Exception:

        raise CredentialVersionError(
            "Credential authentication failed."
        ) from None

    finally:

        plaintext = None
        credential = None
