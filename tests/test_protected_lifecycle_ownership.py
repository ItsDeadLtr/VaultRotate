import pytest

from test_batch_rotation import (
    environment,
    add_account,
    REPLACEMENT,
)

from test_manual_recovery_controller import (
    snapshot,
)

from vaultrotate.core.rotation import RotationState

from vaultrotate.core.protected_rotation import (
    ProtectedRotationError,
)

from vaultrotate.storage import (
    lifecycle_transaction as lifecycle_module,
    rotation_repository,
    execution_claim,
)

from vaultrotate.storage.execution_claim import (
    ExecutionClaimStore,
)

from vaultrotate.storage.rotation_lock import (
    rotation_execution_lock,
)


@pytest.fixture
def owned_task(environment, monkeypatch):

    # Reuse the existing test-only dummy-domain
    # authorization policy. Never authorize real sites.

    from conftest import LEGACY_SIMULATION_MODULES

    assert "test_execution_claim.py" in (
        LEGACY_SIMULATION_MODULES
    )

    from vaultrotate.core.models import Credential

    from vaultrotate.security.encryption import decrypt

    from vaultrotate.core.account_classification import (
        RESTRICTED_CATEGORIES,
    )

    from urllib.parse import urlsplit

    original = (
        rotation_repository.require_stored_account_allowed
    )

    def authorize_dummy(
        connection,
        key,
        account_id,
        operation,
    ):

        row = connection.execute(
            """
            SELECT encrypted_data
            FROM credentials
            WHERE id = ?
            """,
            (account_id,),
        ).fetchone()

        if connection.in_transaction and row:

            credential = Credential.model_validate_json(
                decrypt(
                    row[0],
                    key,
                    (
                        f"VaultRotate-Credential-v1:"
                        f"{account_id}"
                    ).encode(),
                )
            )

            parsed = urlsplit(credential.url)

            hostname = parsed.hostname or ""

            if (
                credential.id == account_id
                and credential.category
                not in RESTRICTED_CATEGORIES
                and credential.manual_only is False
                and parsed.scheme == "https"
                and parsed.port in {None, 443}
                and parsed.username is None
                and parsed.password is None
                and (
                    hostname == "example.invalid"
                    or hostname.endswith(".example.invalid")
                )
            ):

                return None

        return original(
            connection,
            key,
            account_id,
            operation,
        )

    from vaultrotate.core import protected_rotation

    for module in (
        lifecycle_module,
        rotation_repository,
        execution_claim,
        protected_rotation,
    ):

        monkeypatch.setattr(
            module,
            "require_stored_account_allowed",
            authorize_dummy,
        )

    task = add_account(
        environment,
        "owned-lifecycle",
    )

    environment["versions"].bind(task.id)

    claims = ExecutionClaimStore(
        environment["journal"],
        environment["queue"]._repository,
        environment["versions"],
    )

    with rotation_execution_lock(
        environment["path"],
        vault=environment["vault"],
    ) as lease:

        claims.initialize(lease)

        claim = claims.acquire(
            lease,
            task.id,
        )

        yield task, lease, claim, claims


def test_complete_protected_lifecycle(
    environment,
    owned_task,
):

    task, lease, claim, claims = owned_task

    protected = environment["protected"]

    original = environment["store"].get(
        task.account_id
    )

    generated = protected.stage_replacement(
        task.id,
        REPLACEMENT,
        lease=lease,
    )

    assert generated.state == RotationState.GENERATED

    replacement = protected.prepare_website_change(
        task.id,
        lease=lease,
    )

    assert (
        replacement.get_secret_value()
        == REPLACEMENT
    )

    changed = protected.confirm_website_changed(
        task.id,
        lease=lease,
    )

    assert changed.state == RotationState.CHANGED

    verified = protected.confirm_password_verified(
        task.id,
        lease=lease,
    )

    assert verified.state == RotationState.VERIFIED

    assert claims.inspect() == claim

    assert environment["journal"].count() == 1

    assert (
        environment["store"].get(task.account_id)
        == original
    )


@pytest.mark.parametrize(
    "method,args",
    [
        ("stage_replacement", (REPLACEMENT,)),
        ("prepare_website_change", ()),
        ("confirm_website_changed", ()),
        ("confirm_password_verified", ()),
    ],
)
def test_lease_argument_is_mandatory(
    environment,
    owned_task,
    method,
    args,
):

    task, _, _, _ = owned_task

    before = snapshot(environment)

    with pytest.raises(TypeError):

        getattr(
            environment["protected"],
            method,
        )(task.id, *args)

    assert snapshot(environment) == before


def test_invalid_lease_preserves_records(
    environment,
    owned_task,
):

    task, _, _, _ = owned_task

    before = snapshot(environment)

    with pytest.raises(ProtectedRotationError):

        environment["protected"].stage_replacement(
            task.id,
            REPLACEMENT,
            lease=None,
        )

    assert snapshot(environment) == before


def test_missing_claim_prevents_staging(
    environment,
    owned_task,
):

    task, lease, _, _ = owned_task

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            "DELETE FROM execution_claims"
        )

    before = snapshot(environment)

    with pytest.raises(ProtectedRotationError):

        environment["protected"].stage_replacement(
            task.id,
            REPLACEMENT,
            lease=lease,
        )

    assert snapshot(environment) == before


def test_wrong_transition_preserves_records(
    environment,
    owned_task,
):

    task, lease, _, _ = owned_task

    before = snapshot(environment)

    with pytest.raises(ProtectedRotationError):

        environment["protected"].prepare_website_change(
            task.id,
            lease=lease,
        )

    assert snapshot(environment) == before


def test_claim_corruption_prevents_staging(
    environment,
    owned_task,
):

    task, lease, _, _ = owned_task

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            """
            UPDATE execution_claims
            SET encrypted_data = ?
            """,
            (b"invalid",),
        )

    before = snapshot(environment)

    with pytest.raises(ProtectedRotationError):

        environment["protected"].stage_replacement(
            task.id,
            REPLACEMENT,
            lease=lease,
        )

    assert snapshot(environment) == before


def test_failed_final_validation_rolls_back_staging(
    environment,
    owned_task,
    monkeypatch,
):

    task, lease, claim, claims = owned_task

    original = lifecycle_module.validate_recovery_state

    def fail_final_validation(
        connection,
        key,
        current,
    ):

        if current.state == RotationState.GENERATED:

            raise lifecycle_module.LifecycleTransactionError(
                "Simulated final validation failure."
            )

        return original(
            connection,
            key,
            current,
        )

    monkeypatch.setattr(
        lifecycle_module,
        "validate_recovery_state",
        fail_final_validation,
    )

    before = snapshot(environment)

    with pytest.raises(ProtectedRotationError):

        environment["protected"].stage_replacement(
            task.id,
            REPLACEMENT,
            lease=lease,
        )

    assert snapshot(environment) == before

    assert claims.inspect() == claim

    assert environment["journal"].count() == 0


def test_corrupted_recovery_prevents_preparation(
    environment,
    owned_task,
):

    task, lease, _, _ = owned_task

    protected = environment["protected"]

    protected.stage_replacement(
        task.id,
        REPLACEMENT,
        lease=lease,
    )

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            """
            UPDATE recovery_journal
            SET encrypted_data = ?
            WHERE task_id = ?
            """,
            (b"invalid", task.id),
        )

    before = snapshot(environment)

    with pytest.raises(ProtectedRotationError):

        protected.prepare_website_change(
            task.id,
            lease=lease,
        )

    assert snapshot(environment) == before
