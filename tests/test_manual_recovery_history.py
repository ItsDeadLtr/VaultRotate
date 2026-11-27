import json
import sqlite3

from dataclasses import replace
from datetime import datetime, timezone

import pytest

from test_batch_rotation import environment

from test_manual_rotation_management import (
    legacy_rotation,
)

from test_lifecycle_account_policy import (
    set_legacy_state,
)

from test_queue_policy_filtering import (
    PASSWORD,
    REPLACEMENT,
)

from vaultrotate.core.rotation import (
    RotationState,
)

from vaultrotate.core.manual_recovery import (
    ManualRecoveryOutcome,
    RECOVERABLE_STATES,
)

from vaultrotate.security.encryption import (
    encrypt,
    decrypt,
)

from vaultrotate.storage.credential_version import (
    fingerprint_ciphertext,
)

from vaultrotate.storage.manual_recovery_history import (
    ManualRecoveryHistoryError,
    ManualRecoveryHistoryRecord,
    validate_history_record,
    derive_history_key,
    build_history_aad,
    encrypt_history,
    decrypt_history,
    initialize_history,
    insert_history,
    read_history,
)

from vaultrotate.storage.manual_recovery_history_integrity import (
    inspect_manual_history_integrity,
)

from vaultrotate.storage.backup_rotation_integrity import (
    verify_rotation_integrity,
    BackupRotationIntegrityError,
)

from vaultrotate.storage.recovery_reconciliation import (
    RecoveryIssueType,
)


KEY = b"\x01" * 32

OTHER_KEY = b"\x02" * 32

ORIGINAL = "a" * 64

RESULTING = "b" * 64

RECOVERY = "c" * 64


def make_record(**overrides):

    values = {
        "task_id": "dummy-task",
        "account_id": "dummy-account",
        "outcome": ManualRecoveryOutcome.ORIGINAL_CONFIRMED,
        "previous_state": RotationState.RECOVERY_REQUIRED,
        "original_fingerprint": ORIGINAL,
        "resulting_fingerprint": ORIGINAL,
        "recovery_fingerprint": RECOVERY,
        "credential_updated": False,
        "reconciled_at": datetime.now(timezone.utc),
    }

    values.update(overrides)

    return ManualRecoveryHistoryRecord(
        **values
    )


def read_record(data):

    return decrypt_history(
        KEY,
        "dummy-task",
        "dummy-account",
        data,
    )


@pytest.mark.parametrize(
    "outcome",
    [
        ManualRecoveryOutcome.ORIGINAL_CONFIRMED,
        ManualRecoveryOutcome.REPLACEMENT_CONFIRMED,
        ManualRecoveryOutcome.MANUALLY_RESET,
    ],
)
@pytest.mark.parametrize(
    "state",
    list(RECOVERABLE_STATES),
)
def test_history_round_trip(outcome, state):

    updated = (
        outcome != ManualRecoveryOutcome.ORIGINAL_CONFIRMED
    )

    record = make_record(
        outcome=outcome,
        previous_state=state,
        resulting_fingerprint=(
            RESULTING if updated else ORIGINAL
        ),
        credential_updated=updated,
    )

    data = encrypt_history(
        KEY,
        record,
    )

    assert read_record(data) == record


def test_encryption_uses_unique_nonces():

    record = make_record()

    first = encrypt_history(KEY, record)

    second = encrypt_history(KEY, record)

    assert first != second

    assert read_record(first) == record

    assert read_record(second) == record


def test_wrong_key_rejected():

    data = encrypt_history(
        KEY,
        make_record(),
    )

    with pytest.raises(ManualRecoveryHistoryError):

        decrypt_history(
            OTHER_KEY,
            "dummy-task",
            "dummy-account",
            data,
        )


@pytest.mark.parametrize(
    "task_id,account_id",
    [
        ("different-task", "dummy-account"),
        ("dummy-task", "different-account"),
        ("different-task", "different-account"),
    ],
)
def test_wrong_identity_rejected(
    task_id,
    account_id,
):

    data = encrypt_history(
        KEY,
        make_record(),
    )

    with pytest.raises(ManualRecoveryHistoryError):

        decrypt_history(
            KEY,
            task_id,
            account_id,
            data,
        )


@pytest.mark.parametrize(
    "index",
    [0, 11, 12, -1],
)
def test_ciphertext_tampering_rejected(index):

    data = bytearray(
        encrypt_history(
            KEY,
            make_record(),
        )
    )

    data[index] ^= 1

    with pytest.raises(ManualRecoveryHistoryError):

        read_record(bytes(data))


@pytest.mark.parametrize(
    "data",
    [
        None,
        "",
        b"",
        b"x" * 27,
        b"x" * 16385,
    ],
)
def test_invalid_ciphertext_rejected(data):

    with pytest.raises(ManualRecoveryHistoryError):

        read_record(data)


@pytest.mark.parametrize(
    "key",
    [
        None,
        "",
        b"",
        b"x" * 31,
        b"x" * 33,
    ],
)
def test_invalid_keys_rejected(key):

    with pytest.raises(ManualRecoveryHistoryError):

        derive_history_key(key)


@pytest.mark.parametrize(
    "field",
    ["task_id", "account_id"],
)
@pytest.mark.parametrize(
    "value",
    [None, "", " ", 123, True, "x" * 257],
)
def test_invalid_history_identifiers(
    field,
    value,
):

    record = make_record(
        **{field: value}
    )

    with pytest.raises(ManualRecoveryHistoryError):

        validate_history_record(record)


@pytest.mark.parametrize(
    "field",
    [
        "original_fingerprint",
        "resulting_fingerprint",
        "recovery_fingerprint",
    ],
)
@pytest.mark.parametrize(
    "value",
    [
        None,
        "",
        "a" * 63,
        "a" * 65,
        "A" * 64,
        "z" * 64,
    ],
)
def test_invalid_fingerprints_rejected(
    field,
    value,
):

    record = make_record(
        **{field: value}
    )

    with pytest.raises(ManualRecoveryHistoryError):

        validate_history_record(record)


@pytest.mark.parametrize(
    "outcome",
    [
        None,
        True,
        "original",
        ManualRecoveryOutcome.UNKNOWN,
    ],
)
def test_invalid_outcomes_rejected(outcome):

    with pytest.raises(ManualRecoveryHistoryError):

        validate_history_record(
            make_record(
                outcome=outcome
            )
        )


@pytest.mark.parametrize(
    "state",
    [
        state
        for state in RotationState
        if state not in RECOVERABLE_STATES
    ],
)
def test_invalid_previous_states_rejected(state):

    with pytest.raises(ManualRecoveryHistoryError):

        validate_history_record(
            make_record(
                previous_state=state
            )
        )


@pytest.mark.parametrize(
    "value",
    [None, 0, 1, "True"],
)
def test_update_indicator_requires_boolean(value):

    with pytest.raises(ManualRecoveryHistoryError):

        validate_history_record(
            make_record(
                credential_updated=value
            )
        )


def test_unchanged_fingerprint_cannot_indicate_update():

    with pytest.raises(ManualRecoveryHistoryError):

        validate_history_record(
            make_record(
                credential_updated=True
            )
        )


def test_changed_fingerprint_requires_update_indicator():

    with pytest.raises(ManualRecoveryHistoryError):

        validate_history_record(
            make_record(
                resulting_fingerprint=RESULTING
            )
        )


def test_original_confirmation_must_preserve_credential():

    with pytest.raises(ManualRecoveryHistoryError):

        validate_history_record(
            make_record(
                credential_updated=True,
                resulting_fingerprint=RESULTING,
            )
        )


@pytest.mark.parametrize(
    "timestamp",
    [
        None,
        "2026-01-01",
        datetime(2026, 1, 1),
    ],
)
def test_invalid_timestamp_rejected(timestamp):

    with pytest.raises(ManualRecoveryHistoryError):

        validate_history_record(
            make_record(
                reconciled_at=timestamp
            )
        )


def test_history_does_not_contain_password_fields():

    data = encrypt_history(
        KEY,
        make_record(),
    )

    plaintext = decrypt(
        data,
        derive_history_key(KEY),
        build_history_aad(
            "dummy-task",
            "dummy-account",
        ),
    )

    payload = json.loads(plaintext)

    forbidden = {
        "password",
        "master_password",
        "replacement_password",
        "new_password",
        "username",
        "notes",
        "cookies",
        "token",
    }

    assert not forbidden.intersection(payload)

    assert PASSWORD.encode() not in plaintext

    assert REPLACEMENT.encode() not in plaintext


@pytest.mark.parametrize(
    "version",
    [0, 2, True, "1", None],
)
def test_unsupported_payload_version_rejected(version):

    data = encrypt_history(
        KEY,
        make_record(),
    )

    key = derive_history_key(KEY)

    aad = build_history_aad(
        "dummy-task",
        "dummy-account",
    )

    payload = json.loads(
        decrypt(data, key, aad)
    )

    payload["version"] = version

    modified = encrypt(
        json.dumps(payload).encode(),
        key,
        aad,
    )

    with pytest.raises(ManualRecoveryHistoryError):

        read_record(modified)


def test_extra_payload_field_rejected():

    key = derive_history_key(KEY)

    aad = build_history_aad(
        "dummy-task",
        "dummy-account",
    )

    data = encrypt_history(
        KEY,
        make_record(),
    )

    payload = json.loads(
        decrypt(data, key, aad)
    )

    payload["unexpected"] = True

    modified = encrypt(
        json.dumps(payload).encode(),
        key,
        aad,
    )

    with pytest.raises(ManualRecoveryHistoryError):

        read_record(modified)


def test_missing_payload_field_rejected():

    key = derive_history_key(KEY)

    aad = build_history_aad(
        "dummy-task",
        "dummy-account",
    )

    data = encrypt_history(
        KEY,
        make_record(),
    )

    payload = json.loads(
        decrypt(data, key, aad)
    )

    del payload["outcome"]

    modified = encrypt(
        json.dumps(payload).encode(),
        key,
        aad,
    )

    with pytest.raises(ManualRecoveryHistoryError):

        read_record(modified)


@pytest.fixture
def historical_record(environment):

    credential, task = legacy_rotation(
        environment
    )

    journal = environment["journal"]

    set_legacy_state(
        environment,
        task.id,
        RotationState.MANUALLY_RECONCILED,
    )

    current_task = environment["queue"].get(
        task.id
    )

    with journal._connection() as connection:

        connection.execute("BEGIN")

        ciphertext = connection.execute(
            """
            SELECT encrypted_data
            FROM credentials
            WHERE id = ?
            """,
            (credential.id,),
        ).fetchone()[0]

    fingerprint = fingerprint_ciphertext(
        ciphertext
    )

    record = make_record(
        task_id=task.id,
        account_id=credential.id,
        original_fingerprint=fingerprint,
        resulting_fingerprint=fingerprint,
        reconciled_at=current_task.updated_at,
    )

    return credential, current_task, record


def persist_history(environment, record):

    journal = environment["journal"]

    with journal._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        return insert_history(
            connection,
            journal._require_key(),
            record,
        )


def inspect_history(environment):

    journal = environment["journal"]

    tasks = {
        task.id: task
        for task in environment["queue"].list_tasks()
    }

    with journal._connection() as connection:

        connection.execute("BEGIN")

        return inspect_manual_history_integrity(
            connection,
            journal._require_key(),
            tasks,
        )


def test_history_table_initialized(environment):

    with environment["journal"]._connection() as connection:

        row = connection.execute(
            """
            SELECT 1
            FROM sqlite_master
            WHERE type = 'table'
              AND name = 'manual_recovery_history'
            """
        ).fetchone()

    assert row is not None


def test_history_initialization_repeatable(environment):

    journal = environment["journal"]

    with journal._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        initialize_history(connection)

        initialize_history(connection)


def test_history_persistence(
    environment,
    historical_record,
):

    _, _, record = historical_record

    persist_history(
        environment,
        record,
    )

    journal = environment["journal"]

    with journal._connection() as connection:

        connection.execute("BEGIN")

        stored = read_history(
            connection,
            journal._require_key(),
            record.task_id,
        )

    assert stored == record


def test_duplicate_history_rejected(
    environment,
    historical_record,
):

    _, _, record = historical_record

    persist_history(
        environment,
        record,
    )

    with pytest.raises(
        ManualRecoveryHistoryError,
        match="Duplicate",
    ):

        persist_history(
            environment,
            record,
        )


def test_missing_history_detected(
    environment,
    historical_record,
):

    report = inspect_history(environment)

    assert not report.valid

    assert any(
        "history is missing" in issue.message
        for issue in report.issues
    )


def test_valid_history_accepted(
    environment,
    historical_record,
):

    _, _, record = historical_record

    persist_history(
        environment,
        record,
    )

    report = inspect_history(environment)

    assert report.valid

    assert report.total_records == 1


def test_history_for_missing_task_rejected(
    environment,
):

    with pytest.raises(
        ManualRecoveryHistoryError,
        match="task is missing",
    ):

        persist_history(
            environment,
            make_record(),
        )


def test_history_for_pending_task_rejected(
    environment,
):

    credential, task = legacy_rotation(
        environment
    )

    record = make_record(
        task_id=task.id,
        account_id=credential.id,
        reconciled_at=task.updated_at,
    )

    with pytest.raises(
        ManualRecoveryHistoryError,
        match="not been manually reconciled",
    ):

        persist_history(
            environment,
            record,
        )


def test_history_identity_mismatch_rejected(
    environment,
    historical_record,
):

    _, _, record = historical_record

    modified = replace(
        record,
        account_id="different-account",
    )

    with pytest.raises(
        ManualRecoveryHistoryError,
        match="identity mismatch",
    ):

        persist_history(
            environment,
            modified,
        )


def test_history_timestamp_mismatch_rejected(
    environment,
    historical_record,
):

    _, _, record = historical_record

    modified = replace(
        record,
        reconciled_at=datetime(
            2000, 1, 1,
            tzinfo=timezone.utc,
        ),
    )

    with pytest.raises(
        ManualRecoveryHistoryError,
        match="timestamp mismatch",
    ):

        persist_history(
            environment,
            modified,
        )


def test_unresolved_recovery_blocks_history(
    environment,
    historical_record,
):

    credential, task, record = historical_record

    environment["journal"].stage(
        task.id,
        credential.id,
        REPLACEMENT,
    )

    with pytest.raises(
        ManualRecoveryHistoryError,
        match="Unresolved recovery",
    ):

        persist_history(
            environment,
            record,
        )

    assert environment["journal"].count() == 1


def test_corrupted_history_detected(
    environment,
    historical_record,
):

    _, _, record = historical_record

    persist_history(
        environment,
        record,
    )

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            """
            UPDATE manual_recovery_history
            SET encrypted_data = ?
            WHERE task_id = ?
            """,
            (b"invalid", record.task_id),
        )

    report = inspect_history(environment)

    assert not report.valid

    assert any(
        "authentication failed" in issue.message
        for issue in report.issues
    )


def test_history_survives_credential_edit(
    environment,
    historical_record,
):

    from pydantic import SecretStr

    credential, _, record = historical_record

    persist_history(
        environment,
        record,
    )

    updated = credential.model_copy(
        update={
            "password": SecretStr(REPLACEMENT),
        }
    )

    environment["store"].update(updated)

    assert inspect_history(environment).valid


def test_history_survives_credential_deletion(
    environment,
    historical_record,
):

    credential, _, record = historical_record

    persist_history(
        environment,
        record,
    )

    assert environment["store"].delete(
        credential.id
    )

    assert inspect_history(environment).valid


def test_backup_rejects_missing_manual_history(
    environment,
    historical_record,
):

    journal = environment["journal"]

    with journal._connection() as connection:

        connection.execute("BEGIN")

        with pytest.raises(
            BackupRotationIntegrityError,
            match="history is missing",
        ):

            verify_rotation_integrity(
                connection,
                journal._require_key(),
            )


def test_backup_accepts_valid_manual_history(
    environment,
    historical_record,
):

    _, _, record = historical_record

    persist_history(
        environment,
        record,
    )

    journal = environment["journal"]

    with journal._connection() as connection:

        connection.execute("BEGIN")

        report = verify_rotation_integrity(
            connection,
            journal._require_key(),
        )

    assert not report.requires_attention


def test_reconciler_reports_missing_history(
    environment,
    historical_record,
):

    report = environment[
        "reconciler"
    ].inspect()

    assert any(
        issue.issue_type
        == RecoveryIssueType.MANUAL_HISTORY_INCONSISTENCY
        for issue in report.issues
    )


def test_reconciler_accepts_valid_history(
    environment,
    historical_record,
):

    _, _, record = historical_record

    persist_history(
        environment,
        record,
    )

    report = environment[
        "reconciler"
    ].inspect()

    assert not report.requires_attention


@pytest.mark.parametrize(
    "operation",
    ["initialize", "read", "insert", "inspect"],
)
def test_active_transaction_required(operation):

    connection = sqlite3.connect(":memory:")

    try:

        with pytest.raises(
            ManualRecoveryHistoryError,
            match="active transaction",
        ):

            if operation == "initialize":

                initialize_history(connection)

            elif operation == "read":

                read_history(
                    connection,
                    KEY,
                    "dummy-task",
                )

            elif operation == "insert":

                insert_history(
                    connection,
                    KEY,
                    make_record(),
                )

            else:

                inspect_manual_history_integrity(
                    connection,
                    KEY,
                    {},
                )

    finally:

        connection.close()


def test_legacy_database_without_history_table():

    connection = sqlite3.connect(":memory:")

    try:

        connection.execute("BEGIN")

        report = inspect_manual_history_integrity(
            connection,
            KEY,
            {},
        )

        assert report.valid

        assert report.total_records == 0

    finally:

        connection.close()


def test_history_write_rolled_back(
    environment,
    historical_record,
):

    _, _, record = historical_record

    journal = environment["journal"]

    with pytest.raises(
        RuntimeError,
        match="Simulated transaction failure",
    ):

        with journal._connection() as connection:

            connection.execute("BEGIN IMMEDIATE")

            insert_history(
                connection,
                journal._require_key(),
                record,
            )

            raise RuntimeError(
                "Simulated transaction failure"
            )

    with journal._connection() as connection:

        connection.execute("BEGIN")

        assert read_history(
            connection,
            journal._require_key(),
            record.task_id,
        ) is None
