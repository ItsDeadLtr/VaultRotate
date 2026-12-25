from owned_rotation_helpers import rotation_owner, defer_owned

import sqlite3

import pytest

from vaultrotate.core.models import Credential

from vaultrotate.core.rotation import (
    RotationState,
    transition,
)

from vaultrotate.core.authentication_challenge import (
    ChallengeType,
    ChallengeStage,
    RotationMode,
    create_intervention,
)

from vaultrotate.core.persistent_rotation_queue import (
    PersistentRotationQueue,
)

from vaultrotate.core.rotation_deferral import (
    RotationDeferralController,
)

from vaultrotate.core.rotation_resumption import (
    RotationResumptionController,
)

from vaultrotate.core.protected_rotation import (
    ProtectedRotation,
    ProtectedRotationError,
)

from vaultrotate.storage.vault import Vault

from vaultrotate.storage.credentials import (
    CredentialStore,
)

from vaultrotate.storage.recovery_journal import (
    RecoveryJournal,
)

from vaultrotate.storage.rotation_repository import (
    RotationRepository,
    RotationRepositoryError,
)

from vaultrotate.storage.rotation_version import (
    RotationVersionStore,
)

from vaultrotate.storage.intervention_repository import (
    InterventionRepository,
)

from vaultrotate.storage.intervention_guard import (
    InterventionGuardError,
    require_no_pending_intervention,
)


MASTER = "Dummy-Master-Password!2026"
ORIGINAL = "Dummy-Original-Password!2026"
REPLACEMENT = "Dummy-Replacement-Password!2026"


@pytest.fixture
def environment(tmp_path, rotation_owner):

    vault = Vault(tmp_path / "vault.db")
    vault.create(MASTER)

    store = CredentialStore(vault)

    credential = Credential(
        name="Security Test Account",
        url="https://example.invalid",
        username="dummy-user",
        password=ORIGINAL,
    )

    store.add(credential)

    journal = RecoveryJournal(
        vault,
        vault.path,
    )

    journal.initialize()

    repository = RotationRepository(journal)
    repository.initialize()

    queue = PersistentRotationQueue(repository)

    versions = RotationVersionStore(
        journal,
        repository,
    )

    versions.initialize()

    interventions = InterventionRepository(
        journal,
        repository,
    )

    interventions.initialize()

    protected = ProtectedRotation(
        journal,
        repository,
        versions,
    )

    deferral = RotationDeferralController(
        journal,
        repository,
        interventions,
    )

    resumption = RotationResumptionController(
        journal,
        repository,
        interventions,
        versions,
    )

    task = queue.add(
        credential.id,
        100,
    )

    versions.bind(task.id)

    yield {
        "owner": rotation_owner,
        "vault": vault,
        "store": store,
        "credential": credential,
        "journal": journal,
        "repository": repository,
        "queue": queue,
        "versions": versions,
        "interventions": interventions,
        "protected": protected,
        "deferral": deferral,
        "resumption": resumption,
        "task": task,
    }

    vault.lock()


def add_intervention(
    environment,
    challenge=ChallengeType.CAPTCHA,
):

    task = environment["task"]

    intervention = create_intervention(
        task.id,
        task.account_id,
        challenge,
        ChallengeStage.LOGIN,
        RotationMode.UNATTENDED,
    )

    return environment["interventions"].add(
        intervention
    )


def defer(environment):

    return defer_owned(
        environment["deferral"],
        environment["versions"],
        environment["task"].id,
        ChallengeType.CAPTCHA,
        ChallengeStage.LOGIN,
        RotationMode.UNATTENDED,
    )


def assert_pending(environment):

    task = environment["repository"].get(
        environment["task"].id
    )

    assert task.state == RotationState.PENDING


def test_guard_requires_transaction(environment):

    vault = environment["vault"]
    task = environment["task"]

    with sqlite3.connect(vault.path) as connection:

        with pytest.raises(InterventionGuardError):

            require_no_pending_intervention(
                connection,
                vault._key,
                task.id,
                task.account_id,
            )


def test_guard_allows_no_interventions(environment):

    journal = environment["journal"]
    task = environment["task"]

    with journal._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        require_no_pending_intervention(
            connection,
            journal._require_key(),
            task.id,
            task.account_id,
        )


@pytest.mark.parametrize(
    "challenge",
    [
        ChallengeType.CAPTCHA,
        ChallengeType.TOTP,
        ChallengeType.SMS,
        ChallengeType.EMAIL,
    ],
)
def test_guard_blocks_pending_intervention(
    environment,
    challenge,
):

    add_intervention(
        environment,
        challenge,
    )

    journal = environment["journal"]
    task = environment["task"]

    with journal._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        with pytest.raises(InterventionGuardError):

            require_no_pending_intervention(
                connection,
                journal._require_key(),
                task.id,
                task.account_id,
            )


def test_guard_blocks_corrupted_intervention(
    environment,
):

    add_intervention(environment)

    vault = environment["vault"]

    with sqlite3.connect(vault.path) as connection:

        connection.execute(
            """
            UPDATE authentication_interventions
            SET encrypted_data = ?
            """,
            (b"corrupted-record",),
        )

    journal = environment["journal"]
    task = environment["task"]

    with journal._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        with pytest.raises(InterventionGuardError):

            require_no_pending_intervention(
                connection,
                journal._require_key(),
                task.id,
                task.account_id,
            )


def test_direct_deferral_is_blocked(environment):

    task = environment["task"]

    updated = transition(
        task,
        RotationState.DEFERRED,
    )

    with pytest.raises(RotationRepositoryError):

        environment["repository"].update(
            task,
            updated,
        )

    assert_pending(environment)

    assert environment["interventions"].count() == 0


@pytest.mark.parametrize(
    "target",
    [
        RotationState.PENDING,
        RotationState.CANCELLED,
    ],
)
def test_direct_deferred_transition_is_blocked(
    environment,
    target,
):

    defer(environment)

    repository = environment["repository"]

    task = repository.get(
        environment["task"].id
    )

    updated = transition(task, target)

    with pytest.raises(RotationRepositoryError):

        repository.update(
            task,
            updated,
        )

    assert (
        repository.get(task.id).state
        == RotationState.DEFERRED
    )


@pytest.mark.parametrize(
    "target",
    [
        RotationState.GENERATED,
        RotationState.CANCELLED,
        RotationState.FAILED,
    ],
)
def test_pending_intervention_blocks_repository_update(
    environment,
    target,
):

    add_intervention(environment)

    task = environment["task"]

    updated = transition(
        task,
        target,
    )

    with pytest.raises(RotationRepositoryError):

        environment["repository"].update(
            task,
            updated,
        )

    assert_pending(environment)


@pytest.mark.parametrize(
    "challenge",
    [
        ChallengeType.CAPTCHA,
        ChallengeType.TOTP,
        ChallengeType.SMS,
    ],
)
def test_pending_intervention_blocks_staging(
    environment,
    challenge,
):

    environment["owner"].start(environment["protected"], environment["task"].id)

    add_intervention(
        environment,
        challenge,
    )

    with pytest.raises(ProtectedRotationError):

        environment["protected"].stage_replacement(
            environment["task"].id,
            REPLACEMENT,
            lease=environment["owner"].lease,
        )

    assert_pending(environment)

    assert environment["journal"].count() == 0


def test_corrupted_intervention_blocks_staging(
    environment,
):

    environment["owner"].start(environment["protected"], environment["task"].id)

    add_intervention(environment)

    with sqlite3.connect(
        environment["vault"].path
    ) as connection:

        connection.execute(
            """
            UPDATE authentication_interventions
            SET encrypted_data = ?
            """,
            (b"invalid-data",),
        )

    with pytest.raises(ProtectedRotationError):

        environment["protected"].stage_replacement(
            environment["task"].id,
            REPLACEMENT,
            lease=environment["owner"].lease,
        )

    assert_pending(environment)

    assert environment["journal"].count() == 0


def test_pending_intervention_blocks_password_release(
    environment,
):

    protected = environment["protected"]
    task = environment["task"]

    environment["owner"].start(environment["protected"], environment["task"].id)

    protected.stage_replacement(
        task.id,
        REPLACEMENT,
        lease=environment["owner"].lease,
    )

    add_intervention(environment)

    with pytest.raises(ProtectedRotationError):

        protected.prepare_website_change(
            task.id,
            lease=environment["owner"].lease,
        )

    persisted = environment["repository"].get(
        task.id
    )

    assert persisted.state == RotationState.GENERATED

    assert environment["journal"].count() == 1


def test_legitimate_deferral_remains_supported(
    environment,
):

    intervention = defer(environment)

    task = environment["repository"].get(
        environment["task"].id
    )

    assert intervention.is_pending
    assert task.state == RotationState.DEFERRED


def test_legitimate_resumption_remains_supported(
    environment,
):

    intervention = defer(environment)

    updated = environment["resumption"].resume(
        intervention.id,
        confirmed=True,
    )

    assert updated.state == RotationState.PENDING

    assert (
        environment["interventions"].pending_count()
        == 0
    )


def test_resolved_intervention_allows_staging(
    environment,
):

    intervention = defer(environment)

    updated = environment["resumption"].resume(
        intervention.id,
        confirmed=True,
    )

    environment["owner"].start(environment["protected"], environment["task"].id)

    staged = environment["protected"].stage_replacement(
        updated.id,
        REPLACEMENT,
        lease=environment["owner"].lease,
    )

    assert staged.state == RotationState.GENERATED

    assert environment["journal"].count() == 1


def test_normal_staging_remains_supported(
    environment,
):

    environment["owner"].start(environment["protected"], environment["task"].id)

    updated = environment["protected"].stage_replacement(
        environment["task"].id,
        REPLACEMENT,
        lease=environment["owner"].lease,
    )

    assert updated.state == RotationState.GENERATED

    assert environment["journal"].count() == 1


def test_normal_password_release_remains_supported(
    environment,
):

    protected = environment["protected"]
    task = environment["task"]

    environment["owner"].start(environment["protected"], environment["task"].id)

    protected.stage_replacement(
        task.id,
        REPLACEMENT,
        lease=environment["owner"].lease,
    )

    password = protected.prepare_website_change(
        task.id,
        lease=environment["owner"].lease,
    )

    assert password.get_secret_value() == REPLACEMENT

    persisted = environment["repository"].get(
        task.id
    )

    assert (
        persisted.state
        == RotationState.RECOVERY_REQUIRED
    )


def test_blocked_staging_preserves_original_password(
    environment,
):

    environment["owner"].start(environment["protected"], environment["task"].id)

    add_intervention(environment)

    with pytest.raises(ProtectedRotationError):

        environment["protected"].stage_replacement(
            environment["task"].id,
            REPLACEMENT,
            lease=environment["owner"].lease,
        )

    credential = environment["store"].get(
        environment["credential"].id
    )

    assert (
        credential.password.get_secret_value()
        == ORIGINAL
    )


def test_legacy_missing_intervention_table(
    environment,
):

    with sqlite3.connect(
        environment["vault"].path
    ) as connection:

        connection.execute(
            "DROP TABLE authentication_interventions"
        )

    journal = environment["journal"]
    task = environment["task"]

    with journal._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        require_no_pending_intervention(
            connection,
            journal._require_key(),
            task.id,
            task.account_id,
        )
