from owned_rotation_helpers import rotation_owner, defer_owned

import sqlite3
import secrets

import pytest

from vaultrotate.core.models import Credential

from vaultrotate.core.rotation import RotationState

from vaultrotate.core.authentication_challenge import (
    ChallengeType,
    ChallengeStage,
    RotationMode,
)

from vaultrotate.core.persistent_rotation_queue import (
    PersistentRotationQueue,
)

from vaultrotate.core.protected_rotation import (
    ProtectedRotationError,
    ProtectedRotation,
)

from vaultrotate.core.rotation_deferral import (
    RotationDeferralController,
)

from vaultrotate.core.rotation_resumption import (
    RotationResumptionController,
)

from vaultrotate.security.encryption import encrypt

from vaultrotate.storage.vault import Vault

from vaultrotate.storage.credentials import CredentialStore

from vaultrotate.storage.recovery_journal import (
    RecoveryJournal,
)

from vaultrotate.storage.rotation_repository import (
    RotationRepository,
)

from vaultrotate.storage.rotation_version import (
    RotationVersionStore,
    RotationVersionError,
)

from vaultrotate.storage.credential_version import (
    CredentialVersionError,
)

from vaultrotate.storage.credential_integrity import (
    require_authenticated_credential,
)

from vaultrotate.storage.intervention_repository import (
    InterventionRepository,
)

from vaultrotate.storage.rotation_commit import (
    RotationCommitError,
)

from vaultrotate.storage.persistent_rotation_commit import (
    PersistentRotationCommitter,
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
        name="Credential Integrity Test",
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

    committer = PersistentRotationCommitter(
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

    yield {
        "owner": rotation_owner,
        "vault": vault,
        "store": store,
        "credential": credential,
        "journal": journal,
        "repository": repository,
        "queue": queue,
        "versions": versions,
        "protected": protected,
        "committer": committer,
        "interventions": interventions,
        "deferral": deferral,
        "resumption": resumption,
        "task": task,
    }

    vault.lock()


def authenticate(environment):

    journal = environment["journal"]

    with journal._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        require_authenticated_credential(
            connection,
            journal._require_key(),
            environment["credential"].id,
        )


def replace_ciphertext(environment, data):

    with sqlite3.connect(
        environment["vault"].path
    ) as connection:

        connection.execute(
            """
            UPDATE credentials
            SET encrypted_data = ?
            WHERE id = ?
            """,
            (
                data,
                environment["credential"].id,
            ),
        )


def bind(environment):

    return environment["versions"].bind(
        environment["task"].id
    )


def stage(environment):

    bind(environment)

    environment["owner"].start(environment["protected"], environment["task"].id)

    return environment[
        "protected"
    ].stage_replacement(
        environment["task"].id,
        REPLACEMENT,
        lease=environment["owner"].lease,
    )


def verify(environment):

    stage(environment)

    task_id = environment["task"].id

    protected = environment["protected"]

    protected.prepare_website_change(task_id, lease=environment["owner"].lease)
    protected.confirm_website_changed(task_id, lease=environment["owner"].lease)

    return protected.confirm_password_verified(
        task_id,
        lease=environment["owner"].lease,
    )


def assert_recovery_preserved(environment):

    task = environment["task"]

    assert environment["journal"].count() == 1

    record = environment["journal"].get(task.id)

    assert (
        record.replacement_password.get_secret_value()
        == REPLACEMENT
    )


def test_valid_credential_authenticates(environment):

    authenticate(environment)


def test_authentication_requires_transaction(
    environment,
):

    with sqlite3.connect(
        environment["vault"].path
    ) as connection:

        with pytest.raises(CredentialVersionError):

            require_authenticated_credential(
                connection,
                environment["vault"]._key,
                environment["credential"].id,
            )


@pytest.mark.parametrize(
    "key",
    [None, b"", b"short-key", "invalid-key"],
)
def test_invalid_key_rejected(environment, key):

    with sqlite3.connect(
        environment["vault"].path
    ) as connection:

        connection.execute("BEGIN")

        with pytest.raises(CredentialVersionError):

            require_authenticated_credential(
                connection,
                key,
                environment["credential"].id,
            )


def test_incorrect_key_rejected(environment):

    with sqlite3.connect(
        environment["vault"].path
    ) as connection:

        connection.execute("BEGIN")

        with pytest.raises(CredentialVersionError):

            require_authenticated_credential(
                connection,
                secrets.token_bytes(32),
                environment["credential"].id,
            )


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"invalid",
        b"x" * 128,
    ],
)
def test_corrupted_ciphertext_rejected(
    environment,
    data,
):

    replace_ciphertext(
        environment,
        data,
    )

    with pytest.raises(CredentialVersionError):

        authenticate(environment)


def test_missing_credential_rejected(environment):

    with sqlite3.connect(
        environment["vault"].path
    ) as connection:

        connection.execute(
            "DELETE FROM credentials"
        )

    with pytest.raises(CredentialVersionError):

        authenticate(environment)


def test_invalid_encrypted_schema_rejected(
    environment,
):

    store = environment["store"]

    data = encrypt(
        b'{"invalid": true}',
        environment["vault"]._key,
        store._aad(
            environment["credential"].id
        ),
    )

    replace_ciphertext(
        environment,
        data,
    )

    with pytest.raises(CredentialVersionError):

        authenticate(environment)


def test_encrypted_identity_mismatch_rejected(
    environment,
):

    original = environment["credential"]

    modified = original.model_copy(
        update={
            "id": "different-account",
        }
    )

    store = environment["store"]

    data = encrypt(
        store._serialize(modified),
        environment["vault"]._key,
        store._aad(original.id),
    )

    replace_ciphertext(
        environment,
        data,
    )

    with pytest.raises(CredentialVersionError):

        authenticate(environment)


def test_wrong_associated_data_rejected(
    environment,
):

    store = environment["store"]

    data = encrypt(
        store._serialize(
            environment["credential"]
        ),
        environment["vault"]._key,
        b"wrong-associated-data",
    )

    replace_ciphertext(
        environment,
        data,
    )

    with pytest.raises(CredentialVersionError):

        authenticate(environment)


def test_valid_credential_can_be_bound(environment):

    binding = bind(environment)

    assert (
        binding.account_id
        == environment["credential"].id
    )


def test_corrupted_credential_cannot_be_bound(
    environment,
):

    replace_ciphertext(
        environment,
        b"x" * 128,
    )

    with pytest.raises(CredentialVersionError):

        bind(environment)

    assert environment["versions"].get(
        environment["task"].id
    ) is None


def test_valid_existing_binding_can_be_reused(
    environment,
):

    first = bind(environment)
    second = bind(environment)

    assert first == second


def test_corrupted_credential_cannot_reuse_binding(
    environment,
):

    original = bind(environment)

    replace_ciphertext(
        environment,
        b"x" * 128,
    )

    with pytest.raises(CredentialVersionError):

        bind(environment)

    assert environment["versions"].get(
        environment["task"].id
    ) == original


def test_corrupted_binding_tag_rejected(
    environment,
):

    bind(environment)

    with sqlite3.connect(
        environment["vault"].path
    ) as connection:

        connection.execute(
            """
            UPDATE rotation_versions
            SET authentication_tag = ?
            """,
            (b"x" * 32,),
        )

    with pytest.raises(RotationVersionError):

        bind(environment)


def test_committer_requires_version_argument(
    environment,
):

    with pytest.raises(TypeError):

        PersistentRotationCommitter(
            environment["journal"],
            environment["repository"],
        )


def test_committer_rejects_none_version_store(
    environment,
):

    with pytest.raises(RotationCommitError):

        PersistentRotationCommitter(
            environment["journal"],
            environment["repository"],
            None,
        )


def test_committer_rejects_invalid_version_store(
    environment,
):

    with pytest.raises(RotationCommitError):

        PersistentRotationCommitter(
            environment["journal"],
            environment["repository"],
            object(),
        )


def test_missing_binding_blocks_finalization(
    environment,
):

    task = verify(environment)

    with sqlite3.connect(
        environment["vault"].path
    ) as connection:

        connection.execute(
            """
            DELETE FROM rotation_versions
            WHERE task_id = ?
            """,
            (task.id,),
        )

    with pytest.raises(RotationCommitError):

        environment["committer"].finalize(
            task.id,
            lease=environment["owner"].lease,
        )

    assert_recovery_preserved(environment)

    assert environment["repository"].get(
        task.id
    ).state == RotationState.VERIFIED


def test_corrupted_credential_blocks_finalization(
    environment,
):

    task = verify(environment)

    replace_ciphertext(
        environment,
        b"x" * 128,
    )

    with pytest.raises(RotationCommitError):

        environment["committer"].finalize(
            task.id,
            lease=environment["owner"].lease,
        )

    assert_recovery_preserved(environment)


def test_stale_valid_credential_blocks_finalization(
    environment,
):

    task = verify(environment)

    store = environment["store"]
    credential = environment["credential"]

    # Simulate an externally rewritten credential.
    # The plaintext remains valid but its encrypted
    # version no longer matches the binding.

    changed = encrypt(
        store._serialize(credential),
        environment["vault"]._key,
        store._aad(credential.id),
    )

    replace_ciphertext(
        environment,
        changed,
    )

    with pytest.raises(RotationCommitError):

        environment["committer"].finalize(
            task.id,
            lease=environment["owner"].lease,
        )

    assert_recovery_preserved(environment)

    assert (
        store.get(credential.id)
        .password.get_secret_value()
        == ORIGINAL
    )


def test_corrupted_tag_blocks_finalization(
    environment,
):

    task = verify(environment)

    with sqlite3.connect(
        environment["vault"].path
    ) as connection:

        connection.execute(
            """
            UPDATE rotation_versions
            SET authentication_tag = ?
            """,
            (b"invalid",),
        )

    with pytest.raises(RotationCommitError):

        environment["committer"].finalize(
            task.id,
            lease=environment["owner"].lease,
        )

    assert_recovery_preserved(environment)


def test_corruption_blocks_password_release(
    environment,
):

    task = stage(environment)

    replace_ciphertext(
        environment,
        b"x" * 128,
    )

    with pytest.raises(ProtectedRotationError):

        environment[
            "protected"
        ].prepare_website_change(task.id, lease=environment["owner"].lease)

    assert_recovery_preserved(environment)

    assert environment["repository"].get(
        task.id
    ).state == RotationState.GENERATED


def test_corruption_blocks_resumption(environment):

    bind(environment)

    task = environment["task"]

    intervention = defer_owned(
        environment["deferral"],
        environment["versions"],
        task.id,
        ChallengeType.CAPTCHA,
        ChallengeStage.LOGIN,
        RotationMode.UNATTENDED,
    )

    replace_ciphertext(
        environment,
        b"x" * 128,
    )

    with pytest.raises(CredentialVersionError):

        environment["resumption"].resume(
            intervention.id,
            confirmed=True,
        )

    assert environment["repository"].get(
        task.id
    ).state == RotationState.DEFERRED

    assert (
        environment["interventions"].pending_count()
        == 1
    )


def test_valid_rotation_still_completes(environment):

    task = verify(environment)

    result = environment[
        "committer"
    ].finalize(task.id, lease=environment["owner"].lease)

    assert result.state == RotationState.COMPLETED

    assert environment["journal"].count() == 0

    updated = environment["store"].get(
        task.account_id
    )

    assert (
        updated.password.get_secret_value()
        == REPLACEMENT
    )


def test_finalization_rejects_replay(environment):

    task = verify(environment)

    first = environment["committer"].finalize(
        task.id,
        lease=environment["owner"].lease,
    )

    assert first.state == RotationState.COMPLETED

    with environment["journal"]._connection() as connection:
        before = tuple(connection.iterdump())

    with pytest.raises(RotationCommitError, match="already been finalized"):
        environment["committer"].finalize(task.id, lease=environment["owner"].lease)

    with environment["journal"]._connection() as connection:
        assert tuple(connection.iterdump()) == before

    assert environment["repository"].get(task.id) == first
    assert environment["journal"].count() == 0
