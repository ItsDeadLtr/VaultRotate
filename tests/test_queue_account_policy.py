import sqlite3

from contextlib import closing

import pytest

from test_batch_rotation import environment

from vaultrotate.core.models import Credential

from vaultrotate.core.rotation import (
    create_rotation_task,
)

from vaultrotate.core.account_classification import (
    AccountCategory,
)

from vaultrotate.storage.rotation_repository import (
    RotationAdmissionError,
    RotationRepositoryError,
)


PASSWORD = "Dummy-Queue-Password!2026"


def create_account(
    environment,
    url,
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


@pytest.mark.parametrize(
    "url",
    [
        "https://chase.com",
        "https://psecu.com",
        "https://irs.gov",
        "https://ssa.gov",
        "https://paypal.com",
        "https://coinbase.com",
        "https://mychart.com",
        "https://bitwarden.com",
        "https://id.me",
        "https://agency.gov",
        "https://agency.mil",
        "https://agency.gov.uk",
        "https://secure.login.chase.com",
    ],
)
def test_restricted_account_cannot_enter_queue(
    environment,
    url,
):

    credential = create_account(
        environment,
        url,
    )

    with pytest.raises(RotationAdmissionError):

        environment["queue"].add(
            credential.id,
            100,
        )

    assert len(environment["queue"]) == 0


def test_direct_repository_insertion_is_blocked(
    environment,
):

    credential = create_account(
        environment,
        "https://chase.com",
    )

    task = create_rotation_task(
        credential.id,
        100,
    )

    repository = (
        environment["queue"]._repository
    )

    with pytest.raises(RotationAdmissionError):

        repository.add(task)

    assert repository.count() == 0


def test_restricted_metadata_blocks_admission(
    environment,
):

    credential = create_account(
        environment,
        "https://example.com",
        category=AccountCategory.BANKING,
    )

    with pytest.raises(RotationAdmissionError):

        environment["queue"].add(
            credential.id,
            100,
        )


def test_manual_only_account_cannot_enter_queue(
    environment,
):

    credential = create_account(
        environment,
        "https://example.com",
        category=AccountCategory.GENERAL,
        manual_only=True,
    )

    with pytest.raises(RotationAdmissionError):

        environment["queue"].add(
            credential.id,
            100,
        )


def test_unknown_account_cannot_enter_queue(
    environment,
):

    credential = create_account(
        environment,
        "https://example.com",
    )

    with pytest.raises(RotationAdmissionError):

        environment["queue"].add(
            credential.id,
            100,
        )


def test_unsupported_account_cannot_enter_queue(
    environment,
):

    credential = create_account(
        environment,
        "https://example.com",
        category=AccountCategory.GENERAL,
    )

    with pytest.raises(RotationAdmissionError):

        environment["queue"].add(
            credential.id,
            100,
        )


def test_dummy_domain_not_allowed_in_production(
    environment,
):

    credential = create_account(
        environment,
        "https://example.invalid",
        category=AccountCategory.GENERAL,
    )

    with pytest.raises(RotationAdmissionError):

        environment["queue"].add(
            credential.id,
            100,
        )


def test_missing_account_cannot_enter_queue(
    environment,
):

    with pytest.raises(
        RotationRepositoryError,
        match="Account policy validation failed",
    ):

        environment["queue"].add(
            "missing-account",
            100,
        )

    assert len(environment["queue"]) == 0


def test_corrupted_account_cannot_enter_queue(
    environment,
):

    credential = create_account(
        environment,
        "https://example.com",
    )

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
                (
                    b"invalid-ciphertext",
                    credential.id,
                ),
            )

    with pytest.raises(RotationRepositoryError):

        environment["queue"].add(
            credential.id,
            100,
        )

    assert len(environment["queue"]) == 0


def test_rejected_admission_preserves_password(
    environment,
):

    credential = create_account(
        environment,
        "https://chase.com",
    )

    with pytest.raises(RotationAdmissionError):

        environment["queue"].add(
            credential.id,
            100,
        )

    stored = environment["store"].get(
        credential.id
    )

    assert (
        stored.password.get_secret_value()
        == PASSWORD
    )

    assert environment["journal"].count() == 0


def test_rejected_account_remains_manually_editable(
    environment,
):

    credential = create_account(
        environment,
        "https://chase.com",
    )

    with pytest.raises(RotationAdmissionError):

        environment["queue"].add(
            credential.id,
            100,
        )

    replacement = Credential.model_validate({
        **credential.model_dump(),
        "password": "Dummy-Manual-Password!2026",
    })

    environment["store"].update(
        replacement
    )

    stored = environment["store"].get(
        credential.id
    )

    assert (
        stored.password.get_secret_value()
        == "Dummy-Manual-Password!2026"
    )


def test_relabeling_bank_does_not_allow_admission(
    environment,
):

    credential = create_account(
        environment,
        "https://chase.com",
        category=AccountCategory.SHOPPING,
        manual_only=False,
    )

    with pytest.raises(RotationAdmissionError):

        environment["queue"].add(
            credential.id,
            100,
        )

    assert len(environment["queue"]) == 0


def test_policy_denial_does_not_expose_password(
    environment,
):

    credential = create_account(
        environment,
        "https://chase.com",
    )

    with pytest.raises(
        RotationAdmissionError
    ) as error:

        environment["queue"].add(
            credential.id,
            100,
        )

    assert PASSWORD not in str(error.value)
