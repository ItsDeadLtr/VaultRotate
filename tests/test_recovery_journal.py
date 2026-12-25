import sqlite3

import pytest

from vaultrotate.storage.vault import Vault

from vaultrotate.storage.recovery_journal import (
    RecoveryJournal,
    RecoveryJournalError,
)

from vaultrotate.security.recovery_crypto import (
    RecoveryCryptoError,
)


MASTER_PASSWORD = "Dummy-Master-Password!2026"
REPLACEMENT = "Dummy-Replacement-Password!2026"


@pytest.fixture
def environment(tmp_path):
    path = tmp_path / "vault.db"

    vault = Vault(path)
    vault.create(MASTER_PASSWORD)

    journal = RecoveryJournal(vault, path)
    journal.initialize()

    yield vault, path, journal

    vault.lock()


def stage(journal):
    return journal.stage(
        "task-one",
        "account-one",
        REPLACEMENT,
    )


def test_initialize(environment):
    _, _, journal = environment

    assert journal.count() == 0


def test_initialize_twice(environment):
    _, _, journal = environment

    journal.initialize()
    journal.initialize()

    assert journal.count() == 0


def test_stage_record(environment):
    _, _, journal = environment

    result = stage(journal)

    assert result.task_id == "task-one"
    assert result.account_id == "account-one"
    assert journal.count() == 1


def test_retrieve_password(environment):
    _, _, journal = environment

    stage(journal)

    record = journal.get("task-one")

    assert (
        record.replacement_password.get_secret_value()
        == REPLACEMENT
    )


def test_missing_record(environment):
    _, _, journal = environment

    assert journal.get("missing") is None


def test_duplicate_task(environment):
    _, _, journal = environment

    stage(journal)

    with pytest.raises(RecoveryJournalError):
        journal.stage(
            "task-one",
            "account-two",
            REPLACEMENT,
        )

    assert journal.count() == 1


def test_duplicate_account(environment):
    _, _, journal = environment

    stage(journal)

    with pytest.raises(RecoveryJournalError):
        journal.stage(
            "task-two",
            "account-one",
            REPLACEMENT,
        )

    assert journal.count() == 1


def test_duplicate_preserves_original(environment):
    _, _, journal = environment

    stage(journal)

    with pytest.raises(RecoveryJournalError):
        journal.stage(
            "task-one",
            "account-one",
            "DifferentPassword!",
        )

    record = journal.get("task-one")

    assert (
        record.replacement_password.get_secret_value()
        == REPLACEMENT
    )


def test_multiple_accounts(environment):
    _, _, journal = environment

    stage(journal)

    journal.stage(
        "task-two",
        "account-two",
        "AnotherDummyPassword!",
    )

    assert journal.count() == 2


def test_list_records(environment):
    _, _, journal = environment

    stage(journal)

    records = journal.list_records()

    assert len(records) == 1
    assert records[0].task_id == "task-one"


def test_summary_excludes_password(environment):
    _, _, journal = environment

    stage(journal)

    assert REPLACEMENT not in repr(
        journal.list_records()
    )


def test_pending_recovery(environment):
    _, _, journal = environment

    stage(journal)

    assert journal.has_pending_recovery(
        "account-one"
    )

    assert not journal.has_pending_recovery(
        "unknown-account"
    )


def test_ciphertext_storage(environment):
    _, path, journal = environment

    stage(journal)

    with sqlite3.connect(path) as connection:
        row = connection.execute(
            """
            SELECT encrypted_data
            FROM recovery_journal
            """
        ).fetchone()

    assert isinstance(row[0], bytes)
    assert REPLACEMENT.encode() not in row[0]


def test_no_plaintext_in_database(environment):
    _, path, journal = environment

    stage(journal)

    assert REPLACEMENT.encode() not in (
        path.read_bytes()
    )


def test_reopen_journal(environment):
    vault, path, journal = environment

    stage(journal)

    reopened = RecoveryJournal(vault, path)

    record = reopened.get("task-one")

    assert (
        record.replacement_password.get_secret_value()
        == REPLACEMENT
    )


def test_reopen_vault(environment):
    vault, path, journal = environment

    stage(journal)

    vault.lock()

    reopened = Vault(path)
    reopened.unlock(MASTER_PASSWORD)

    try:
        recovered = RecoveryJournal(
            reopened,
            path,
        )

        record = recovered.get("task-one")

        assert (
            record.replacement_password.get_secret_value()
            == REPLACEMENT
        )

    finally:
        reopened.lock()


def test_locked_vault_blocks_read(environment):
    vault, _, journal = environment

    stage(journal)
    vault.lock()

    with pytest.raises(RecoveryJournalError):
        journal.get("task-one")


def test_locked_vault_blocks_write(environment):
    vault, _, journal = environment

    vault.lock()

    with pytest.raises(RecoveryJournalError):
        stage(journal)


def test_locked_vault_blocks_listing(environment):
    vault, _, journal = environment

    vault.lock()

    with pytest.raises(RecoveryJournalError):
        journal.list_records()


def test_locked_vault_blocks_count(environment):
    vault, _, journal = environment

    vault.lock()

    with pytest.raises(RecoveryJournalError):
        journal.count()


def test_locked_vault_blocks_initialization(
    environment,
):
    vault, _, journal = environment

    vault.lock()

    with pytest.raises(RecoveryJournalError):
        journal.initialize()


def test_tampered_ciphertext(environment):
    _, path, journal = environment

    stage(journal)

    with sqlite3.connect(path) as connection:
        connection.execute(
            """
            UPDATE recovery_journal
            SET encrypted_data = ?
            WHERE task_id = ?
            """,
            (b"invalid", "task-one"),
        )

    with pytest.raises(RecoveryCryptoError):
        journal.get("task-one")


def test_tampered_account_identity(environment):
    _, path, journal = environment

    stage(journal)

    with sqlite3.connect(path) as connection:
        connection.execute(
            """
            UPDATE recovery_journal
            SET account_id = ?
            WHERE task_id = ?
            """,
            ("other-account", "task-one"),
        )

    with pytest.raises(RecoveryCryptoError):
        journal.get("task-one")


def test_invalid_password_not_stored(environment):
    _, _, journal = environment

    with pytest.raises(RecoveryCryptoError):
        journal.stage(
            "task-one",
            "account-one",
            "",
        )

    assert journal.count() == 0


def test_initialize_preserves_records(environment):
    _, _, journal = environment

    stage(journal)
    journal.initialize()

    assert journal.count() == 1


def test_missing_database(environment, tmp_path):
    vault, _, _ = environment

    missing = tmp_path / "missing.db"

    journal = RecoveryJournal(vault, missing)

    with pytest.raises(RecoveryJournalError):
        journal.initialize()

    assert not missing.exists()
