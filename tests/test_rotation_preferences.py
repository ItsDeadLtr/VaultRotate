import sqlite3

import pytest

from vaultrotate.core.authentication_challenge import (
    RotationMode,
)

from vaultrotate.core.rotation_preferences import (
    RotationPreferences,
    RotationPreferencesError,
)

from vaultrotate.storage.rotation_preferences_store import (
    RotationPreferencesStore,
    RotationPreferencesStoreError,
    derive_preferences_key,
    encrypt_preferences,
    decrypt_preferences,
)

from vaultrotate.storage.vault import Vault

from vaultrotate.storage.recovery_journal import (
    RecoveryJournal,
    RecoveryJournalError,
)


MASTER = "Dummy-Master-Password!2026"


@pytest.fixture
def environment(tmp_path):

    path = tmp_path / "vault.db"

    vault = Vault(path)
    vault.create(MASTER)

    journal = RecoveryJournal(
        vault,
        path,
    )

    journal.initialize()

    store = RotationPreferencesStore(
        journal
    )

    store.initialize()

    yield vault, path, journal, store

    vault.lock()


def test_default_preferences():

    preferences = RotationPreferences()

    assert preferences.is_attended
    assert not preferences.is_unattended
    assert preferences.max_accounts == 25


def test_unattended_preferences():

    preferences = RotationPreferences(
        mode=RotationMode.UNATTENDED,
        max_accounts=100,
    )

    assert preferences.is_unattended
    assert not preferences.is_attended
    assert preferences.max_accounts == 100


def test_mandatory_safety_settings():

    preferences = RotationPreferences()

    assert preferences.stop_on_rate_limit
    assert preferences.stop_on_uncertain_change
    assert preferences.requires_confirmation

    assert not preferences.retry_deferred_accounts
    assert not preferences.auto_resume
    assert not preferences.auto_start


@pytest.mark.parametrize(
    "limit",
    [
        0,
        -1,
        True,
        False,
        10001,
        "25",
        25.5,
        None,
    ],
)
def test_invalid_batch_limits(limit):

    with pytest.raises(
        RotationPreferencesError
    ):

        RotationPreferences(
            max_accounts=limit
        )


@pytest.mark.parametrize(
    "mode",
    [
        None,
        "Unattended",
        1,
    ],
)
def test_invalid_rotation_mode(mode):

    with pytest.raises(
        RotationPreferencesError
    ):

        RotationPreferences(
            mode=mode
        )


@pytest.mark.parametrize(
    "limit",
    [1, 10000],
)
def test_valid_batch_boundaries(limit):

    preferences = RotationPreferences(
        max_accounts=limit
    )

    assert preferences.max_accounts == limit


def test_serialization_round_trip():

    original = RotationPreferences(
        mode=RotationMode.UNATTENDED,
        max_accounts=250,
    )

    assert (
        RotationPreferences.from_dict(
            original.to_dict()
        )
        == original
    )


def test_missing_schema_fields():

    with pytest.raises(
        RotationPreferencesError
    ):

        RotationPreferences.from_dict(
            {"version": 1}
        )


def test_unexpected_schema_fields():

    data = RotationPreferences().to_dict()

    data["auto_start"] = True

    with pytest.raises(
        RotationPreferencesError
    ):

        RotationPreferences.from_dict(data)


@pytest.mark.parametrize(
    "version",
    [
        0,
        2,
        True,
        "1",
    ],
)
def test_unsupported_schema_version(version):

    data = RotationPreferences().to_dict()

    data["version"] = version

    with pytest.raises(
        RotationPreferencesError
    ):

        RotationPreferences.from_dict(data)


def test_initial_preferences(environment):

    assert (
        environment[3].load()
        == RotationPreferences()
    )


def test_save_and_load(environment):

    preferences = RotationPreferences(
        mode=RotationMode.UNATTENDED,
        max_accounts=500,
    )

    environment[3].save(preferences)

    assert (
        environment[3].load()
        == preferences
    )


def test_reset_preferences(environment):

    store = environment[3]

    store.save(
        RotationPreferences(
            mode=RotationMode.UNATTENDED,
            max_accounts=100,
        )
    )

    store.reset()

    assert store.load() == RotationPreferences()


def test_initialize_preserves_preferences(
    environment,
):

    store = environment[3]

    preferences = RotationPreferences(
        mode=RotationMode.UNATTENDED,
        max_accounts=200,
    )

    store.save(preferences)

    store.initialize()

    assert store.load() == preferences


def test_persistence_after_restart(environment):

    vault, path, journal, store = environment

    preferences = RotationPreferences(
        mode=RotationMode.UNATTENDED,
        max_accounts=150,
    )

    store.save(preferences)

    vault.lock()

    reopened = Vault(path)
    reopened.unlock(MASTER)

    try:

        reopened_journal = RecoveryJournal(
            reopened,
            path,
        )

        reopened_store = RotationPreferencesStore(
            reopened_journal
        )

        assert (
            reopened_store.load()
            == preferences
        )

    finally:

        reopened.lock()


def test_encryption_round_trip():

    key = b"a" * 32

    preferences = RotationPreferences(
        mode=RotationMode.UNATTENDED,
        max_accounts=75,
    )

    encrypted_data = encrypt_preferences(
        key,
        preferences,
    )

    assert (
        decrypt_preferences(
            key,
            encrypted_data,
        )
        == preferences
    )


def test_encryption_is_randomized():

    key = b"a" * 32

    preferences = RotationPreferences()

    first = encrypt_preferences(
        key,
        preferences,
    )

    second = encrypt_preferences(
        key,
        preferences,
    )

    assert first != second


def test_key_separation():

    key = b"a" * 32

    derived = derive_preferences_key(
        key
    )

    assert len(derived) == 32
    assert derived != key

    assert (
        derive_preferences_key(key)
        == derived
    )


def test_wrong_encryption_key():

    encrypted_data = encrypt_preferences(
        b"a" * 32,
        RotationPreferences(),
    )

    with pytest.raises(
        RotationPreferencesStoreError
    ):

        decrypt_preferences(
            b"b" * 32,
            encrypted_data,
        )


def test_corrupted_ciphertext():

    encrypted_data = bytearray(
        encrypt_preferences(
            b"a" * 32,
            RotationPreferences(),
        )
    )

    encrypted_data[-1] ^= 1

    with pytest.raises(
        RotationPreferencesStoreError
    ):

        decrypt_preferences(
            b"a" * 32,
            bytes(encrypted_data),
        )


def test_preferences_are_encrypted(environment):

    environment[3].save(
        RotationPreferences(
            mode=RotationMode.UNATTENDED,
            max_accounts=100,
        )
    )

    with sqlite3.connect(
        environment[1]
    ) as connection:

        row = connection.execute(
            """
            SELECT encrypted_data
            FROM rotation_preferences
            WHERE id = 1
            """
        ).fetchone()

    assert b"Unattended" not in row[0]
    assert b"max_accounts" not in row[0]


def test_missing_preferences_rejected(environment):

    with sqlite3.connect(
        environment[1]
    ) as connection:

        connection.execute(
            "DELETE FROM rotation_preferences"
        )

    with pytest.raises(
        RotationPreferencesStoreError
    ):

        environment[3].load()


def test_corrupted_preferences_rejected(environment):

    with sqlite3.connect(
        environment[1]
    ) as connection:

        connection.execute(
            """
            UPDATE rotation_preferences
            SET encrypted_data = ?
            WHERE id = 1
            """,
            (b"invalid",),
        )

    with pytest.raises(
        RotationPreferencesStoreError
    ):

        environment[3].load()


def test_corrupted_preferences_not_overwritten(
    environment,
):

    with sqlite3.connect(
        environment[1]
    ) as connection:

        connection.execute(
            """
            UPDATE rotation_preferences
            SET encrypted_data = ?
            WHERE id = 1
            """,
            (b"invalid",),
        )

    with pytest.raises(
        RotationPreferencesStoreError
    ):

        environment[3].save(
            RotationPreferences()
        )

    with sqlite3.connect(
        environment[1]
    ) as connection:

        row = connection.execute(
            """
            SELECT encrypted_data
            FROM rotation_preferences
            WHERE id = 1
            """
        ).fetchone()

    assert row[0] == b"invalid"


def test_locked_vault_blocks_read(environment):

    environment[0].lock()

    with pytest.raises(
        RecoveryJournalError
    ):

        environment[3].load()


def test_locked_vault_blocks_write(environment):

    environment[0].lock()

    with pytest.raises(
        RecoveryJournalError
    ):

        environment[3].save(
            RotationPreferences()
        )


def test_invalid_preferences_object(environment):

    with pytest.raises(
        RotationPreferencesStoreError
    ):

        environment[3].save(
            {"mode": "Unattended"}
        )


def test_atomic_save_failure(environment):

    store = environment[3]

    original = store.load()

    with sqlite3.connect(
        environment[1]
    ) as connection:

        connection.execute(
            """
            CREATE TRIGGER block_preferences_update
            BEFORE UPDATE ON rotation_preferences
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Simulated preferences failure'
                );
            END
            """
        )

    with pytest.raises(sqlite3.DatabaseError):

        store.save(
            RotationPreferences(
                mode=RotationMode.UNATTENDED,
                max_accounts=100,
            )
        )

    assert store.load() == original


def test_initialize_rejects_corruption(environment):

    with sqlite3.connect(
        environment[1]
    ) as connection:

        connection.execute(
            """
            UPDATE rotation_preferences
            SET encrypted_data = ?
            WHERE id = 1
            """,
            (b"invalid",),
        )

    with pytest.raises(
        RotationPreferencesStoreError
    ):

        environment[3].initialize()


def test_missing_preferences_save_rejected(
    environment,
):

    with sqlite3.connect(
        environment[1]
    ) as connection:

        connection.execute(
            "DELETE FROM rotation_preferences"
        )

    with pytest.raises(
        RotationPreferencesStoreError
    ):

        environment[3].save(
            RotationPreferences()
        )
