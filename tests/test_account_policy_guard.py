import json
import sqlite3
import secrets

from contextlib import closing

import pytest

from test_batch_rotation import environment

from vaultrotate.core.models import Credential

from vaultrotate.core.account_classification import (
    AccountCategory,
)

from vaultrotate.security.encryption import encrypt

from vaultrotate.security.account_access_policy import (
    AccountOperation,
    AccessDenialReason,
)

from vaultrotate.storage.account_policy_guard import (
    AccountPolicyGuardError,
    AccountAutomationDeniedError,
    evaluate_stored_account,
    require_stored_account_allowed,
)


PASSWORD = "Dummy-Account-Password!2026"


def create_account(
    environment,
    *,
    url="https://example.com",
    category=AccountCategory.UNKNOWN,
    manual_only=False,
):

    credential = Credential(
        name="Dummy account",
        url=url,
        username="dummy-user",
        password=PASSWORD,
        category=category,
        manual_only=manual_only,
    )

    environment["store"].add(credential)

    return credential


def evaluate(
    environment,
    account_id,
    operation=AccountOperation.AUTHENTICATE,
):

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN")

        return evaluate_stored_account(
            connection,
            environment["journal"]._require_key(),
            account_id,
            operation,
        )


def replace_ciphertext(
    environment,
    account_id,
    encrypted_data,
):

    with closing(
        sqlite3.connect(environment["path"])
    ) as connection:

        with connection:

            connection.execute(
                """
                UPDATE credentials
                SET encrypted_data = ?
                WHERE id = ?
                """,
                (encrypted_data, account_id),
            )


def test_legacy_credential_defaults():

    credential = Credential(
        name="Legacy account",
        url="https://example.com",
        username="dummy",
        password=PASSWORD,
    )

    assert credential.category == AccountCategory.UNKNOWN

    assert credential.manual_only is False


def test_legacy_json_loads():

    payload = json.dumps({
        "name": "Legacy account",
        "url": "https://example.com",
        "username": "dummy",
        "password": PASSWORD,
    })

    credential = Credential.model_validate_json(
        payload
    )

    assert credential.category == AccountCategory.UNKNOWN

    assert credential.manual_only is False


@pytest.mark.parametrize(
    "value",
    [None, 0, 1, "true", "false"],
)
def test_invalid_manual_only_rejected(value):

    with pytest.raises(ValueError):

        Credential(
            name="Dummy",
            url="https://example.com",
            username="dummy",
            password=PASSWORD,
            manual_only=value,
        )


def test_invalid_category_rejected():

    with pytest.raises(ValueError):

        Credential(
            name="Dummy",
            url="https://example.com",
            username="dummy",
            password=PASSWORD,
            category="invalid-category",
        )


def test_category_persists_in_vault(environment):

    credential = create_account(
        environment,
        category=AccountCategory.BANKING,
    )

    stored = environment["store"].get(
        credential.id
    )

    assert stored.category == AccountCategory.BANKING


def test_manual_only_persists_in_vault(environment):

    credential = create_account(
        environment,
        manual_only=True,
    )

    stored = environment["store"].get(
        credential.id
    )

    assert stored.manual_only is True


@pytest.mark.parametrize(
    "url, category",
    [
        ("https://chase.com", AccountCategory.BANKING),
        ("https://irs.gov", AccountCategory.TAX_SERVICES),
        ("https://paypal.com", AccountCategory.PAYMENT_PROCESSOR),
        ("https://mychart.com", AccountCategory.HEALTHCARE),
        ("https://coinbase.com", AccountCategory.CRYPTOCURRENCY),
        ("https://id.me", AccountCategory.IDENTITY_VERIFICATION),
        ("https://bitwarden.com", AccountCategory.PASSWORD_MANAGER),
    ],
)
def test_stored_restricted_domain(
    environment,
    url,
    category,
):

    credential = create_account(
        environment,
        url=url,
        category=AccountCategory.GENERAL,
    )

    decision = evaluate(
        environment,
        credential.id,
    )

    assert not decision.allowed

    assert decision.category == category

    assert decision.is_mandatory_restriction


def test_stored_restricted_category(environment):

    credential = create_account(
        environment,
        category=AccountCategory.BANKING,
    )

    decision = evaluate(
        environment,
        credential.id,
    )

    assert not decision.allowed

    assert (
        decision.reason
        == AccessDenialReason.RESTRICTED_CATEGORY
    )


def test_stored_manual_only_restriction(environment):

    credential = create_account(
        environment,
        category=AccountCategory.GENERAL,
        manual_only=True,
    )

    decision = evaluate(
        environment,
        credential.id,
    )

    assert (
        decision.reason
        == AccessDenialReason.USER_RESTRICTED
    )

    assert not decision.allowed


def test_stored_unknown_account_denied(environment):

    credential = create_account(environment)

    decision = evaluate(
        environment,
        credential.id,
    )

    assert not decision.allowed

    assert (
        decision.reason
        == AccessDenialReason.UNKNOWN_CATEGORY
    )


def test_missing_credential_rejected(environment):

    with pytest.raises(
        AccountPolicyGuardError,
        match="credential is missing",
    ):

        evaluate(
            environment,
            "missing-account",
        )


def test_corrupted_ciphertext_rejected(environment):

    credential = create_account(environment)

    replace_ciphertext(
        environment,
        credential.id,
        b"invalid-ciphertext",
    )

    with pytest.raises(
        AccountPolicyGuardError,
        match="authentication failed",
    ):

        evaluate(
            environment,
            credential.id,
        )


def test_wrong_vault_key_rejected(environment):

    credential = create_account(environment)

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN")

        with pytest.raises(AccountPolicyGuardError):

            evaluate_stored_account(
                connection,
                secrets.token_bytes(32),
                credential.id,
                AccountOperation.AUTHENTICATE,
            )


def test_credential_identity_mismatch_rejected(
    environment,
):

    original = create_account(environment)

    modified = original.model_copy(
        update={"id": "different-account"}
    )

    encrypted = encrypt(
        environment["store"]._serialize(modified),
        environment["journal"]._require_key(),
        (
            f"VaultRotate-Credential-v1:{original.id}"
        ).encode("utf-8"),
    )

    replace_ciphertext(
        environment,
        original.id,
        encrypted,
    )

    with pytest.raises(
        AccountPolicyGuardError,
        match="identity mismatch",
    ):

        evaluate(
            environment,
            original.id,
        )


def test_transplanted_ciphertext_rejected(environment):

    first = create_account(environment)

    second = create_account(environment)

    with closing(
        sqlite3.connect(environment["path"])
    ) as connection:

        encrypted = connection.execute(
            """
            SELECT encrypted_data
            FROM credentials
            WHERE id = ?
            """,
            (first.id,),
        ).fetchone()[0]

    replace_ciphertext(
        environment,
        second.id,
        encrypted,
    )

    with pytest.raises(AccountPolicyGuardError):

        evaluate(
            environment,
            second.id,
        )


def test_transaction_required(environment):

    credential = create_account(environment)

    with environment["journal"]._connection() as connection:

        with pytest.raises(
            AccountPolicyGuardError,
            match="active transaction",
        ):

            evaluate_stored_account(
                connection,
                environment["journal"]._require_key(),
                credential.id,
                AccountOperation.AUTHENTICATE,
            )


@pytest.mark.parametrize(
    "key",
    [None, b"", b"short", "invalid"],
)
def test_invalid_key_rejected(environment, key):

    credential = create_account(environment)

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN")

        with pytest.raises(AccountPolicyGuardError):

            evaluate_stored_account(
                connection,
                key,
                credential.id,
                AccountOperation.AUTHENTICATE,
            )


@pytest.mark.parametrize(
    "account_id",
    [None, "", " ", 123, "x" * 257],
)
def test_invalid_account_id_rejected(
    environment,
    account_id,
):

    with pytest.raises(AccountPolicyGuardError):

        evaluate(
            environment,
            account_id,
        )


@pytest.mark.parametrize(
    "operation",
    list(AccountOperation),
)
def test_required_policy_blocks_restricted_account(
    environment,
    operation,
):

    credential = create_account(
        environment,
        url="https://chase.com",
    )

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN")

        with pytest.raises(
            AccountAutomationDeniedError
        ) as error:

            require_stored_account_allowed(
                connection,
                environment["journal"]._require_key(),
                credential.id,
                operation,
            )

        assert error.value.decision.is_mandatory_restriction


def test_policy_does_not_expose_password(environment):

    credential = create_account(
        environment,
        url="https://chase.com",
    )

    decision = evaluate(
        environment,
        credential.id,
    )

    assert PASSWORD not in repr(decision)


def test_restricted_account_can_be_stored(environment):

    credential = create_account(
        environment,
        url="https://chase.com",
    )

    stored = environment["store"].get(
        credential.id
    )

    assert (
        stored.password.get_secret_value()
        == PASSWORD
    )


def test_restricted_account_can_be_manually_updated(
    environment,
):

    credential = create_account(
        environment,
        url="https://chase.com",
    )

    replacement = Credential.model_validate({
        **credential.model_dump(),
        "password": "Dummy-New-Password!2026",
    })

    environment["store"].update(replacement)

    updated = environment["store"].get(
        credential.id
    )

    assert (
        updated.password.get_secret_value()
        == "Dummy-New-Password!2026"
    )

    assert not evaluate(
        environment,
        credential.id,
    ).allowed
