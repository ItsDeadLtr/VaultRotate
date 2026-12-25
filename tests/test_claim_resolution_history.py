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

from vaultrotate.core.rotation import RotationState

from vaultrotate.storage.claim_resolution_history import (
    ClaimResolutionHistoryError,
    ClaimResolutionOutcome,
    ClaimResolutionRecord,
    EXPECTED_STATES,
    validate_record,
    derive_history_key,
    encrypt_resolution,
    decrypt_resolution,
    initialize_claim_history,
    read_resolution,
    insert_resolution,
)


KEY = b"\x01" * 32

OTHER_KEY = b"\x02" * 32

EXECUTION_ID = "a" * 64

CLAIM_FINGERPRINT = "b" * 64


def make_record(**overrides):

    values = {
        "execution_id": EXECUTION_ID,
        "task_id": "dummy-task",
        "account_id": "dummy-account",
        "claim_fingerprint": CLAIM_FINGERPRINT,
        "outcome": ClaimResolutionOutcome.PENDING_CANCELLED,
        "resulting_state": RotationState.CANCELLED,
        "resolved_at": datetime.now(timezone.utc),
    }

    values.update(overrides)

    return ClaimResolutionRecord(**values)


def decrypt_record(data, key=KEY):

    return decrypt_resolution(
        key,
        EXECUTION_ID,
        "dummy-task",
        "dummy-account",
        data,
    )


@pytest.mark.parametrize(
    "outcome,state",
    list(EXPECTED_STATES.items()),
)
def test_resolution_round_trip(outcome, state):

    record = make_record(
        outcome=outcome,
        resulting_state=state,
    )

    encrypted = encrypt_resolution(
        KEY,
        record,
    )

    assert decrypt_record(encrypted) == record


def test_unique_nonces():

    record = make_record()

    first = encrypt_resolution(KEY, record)

    second = encrypt_resolution(KEY, record)

    assert first != second

    assert decrypt_record(first) == record

    assert decrypt_record(second) == record


def test_wrong_key_rejected():

    data = encrypt_resolution(
        KEY,
        make_record(),
    )

    with pytest.raises(
        ClaimResolutionHistoryError
    ):

        decrypt_record(data, OTHER_KEY)


@pytest.mark.parametrize(
    "index",
    [0, 11, 12, -1],
)
def test_tampered_ciphertext_rejected(index):

    data = bytearray(
        encrypt_resolution(
            KEY,
            make_record(),
        )
    )

    data[index] ^= 1

    with pytest.raises(
        ClaimResolutionHistoryError
    ):

        decrypt_record(bytes(data))


@pytest.mark.parametrize(
    "execution_id,task_id,account_id",
    [
        ("c" * 64, "dummy-task", "dummy-account"),
        (EXECUTION_ID, "other-task", "dummy-account"),
        (EXECUTION_ID, "dummy-task", "other-account"),
    ],
)
def test_identity_substitution_rejected(
    execution_id,
    task_id,
    account_id,
):

    data = encrypt_resolution(
        KEY,
        make_record(),
    )

    with pytest.raises(
        ClaimResolutionHistoryError
    ):

        decrypt_resolution(
            KEY,
            execution_id,
            task_id,
            account_id,
            data,
        )


@pytest.mark.parametrize(
    "field",
    ["execution_id", "claim_fingerprint"],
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
        123,
    ],
)
def test_invalid_fingerprints(field, value):

    with pytest.raises(
        ClaimResolutionHistoryError
    ):

        validate_record(
            make_record(**{field: value})
        )


@pytest.mark.parametrize(
    "field",
    ["task_id", "account_id"],
)
@pytest.mark.parametrize(
    "value",
    [None, "", " ", True, 123, "x" * 257],
)
def test_invalid_identifiers(field, value):

    with pytest.raises(
        ClaimResolutionHistoryError
    ):

        validate_record(
            make_record(**{field: value})
        )


@pytest.mark.parametrize(
    "outcome",
    list(ClaimResolutionOutcome),
)
@pytest.mark.parametrize(
    "state",
    list(RotationState),
)
def test_outcome_state_consistency(
    outcome,
    state,
):

    record = make_record(
        outcome=outcome,
        resulting_state=state,
    )

    if state == EXPECTED_STATES[outcome]:

        assert validate_record(record) == record

    else:

        with pytest.raises(
            ClaimResolutionHistoryError
        ):

            validate_record(record)


@pytest.mark.parametrize(
    "timestamp",
    [
        None,
        "2026-01-01",
        datetime(2026, 1, 1),
    ],
)
def test_invalid_timestamp(timestamp):

    with pytest.raises(
        ClaimResolutionHistoryError
    ):

        validate_record(
            make_record(
                resolved_at=timestamp
            )
        )


@pytest.mark.parametrize(
    "key",
    [None, "", b"", b"x" * 31, b"x" * 33],
)
def test_invalid_encryption_key(key):

    with pytest.raises(
        ClaimResolutionHistoryError
    ):

        derive_history_key(key)


@pytest.mark.parametrize(
    "data",
    [None, "", b"", b"x" * 27, b"x" * 16385],
)
def test_invalid_encrypted_data(data):

    with pytest.raises(
        ClaimResolutionHistoryError
    ):

        decrypt_record(data)


@pytest.fixture
def stored_task(environment):

    credential, task = legacy_rotation(
        environment
    )

    set_legacy_state(
        environment,
        task.id,
        RotationState.CANCELLED,
    )

    return environment["queue"].get(
        task.id
    )


@pytest.fixture
def resolution_record(stored_task):

    return make_record(
        task_id=stored_task.id,
        account_id=stored_task.account_id,
        resolved_at=max(
            datetime.now(timezone.utc),
            stored_task.updated_at,
        ),
    )


def persist(environment, record):

    journal = environment["journal"]

    with journal._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        return insert_resolution(
            connection,
            journal._require_key(),
            record,
        )


def read(environment, execution_id):

    journal = environment["journal"]

    with journal._connection() as connection:

        connection.execute("BEGIN")

        return read_resolution(
            connection,
            journal._require_key(),
            execution_id,
        )


def test_history_table_initialized(environment):

    with environment["journal"]._connection() as connection:

        row = connection.execute(
            """
            SELECT 1 FROM sqlite_master
            WHERE type = 'table'
              AND name = 'claim_resolution_history'
            """
        ).fetchone()

    assert row is not None


def test_history_initialization_repeatable(
    environment,
):

    with environment["journal"]._connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        initialize_claim_history(connection)

        initialize_claim_history(connection)


def test_history_persistence(
    environment,
    resolution_record,
):

    persist(
        environment,
        resolution_record,
    )

    assert read(
        environment,
        EXECUTION_ID,
    ) == resolution_record


def test_missing_history_returns_none(environment):

    assert read(
        environment,
        EXECUTION_ID,
    ) is None


def test_duplicate_execution_history_rejected(
    environment,
    resolution_record,
):

    persist(
        environment,
        resolution_record,
    )

    with pytest.raises(
        ClaimResolutionHistoryError,
        match="Duplicate",
    ):

        persist(
            environment,
            resolution_record,
        )


def test_history_for_missing_task_rejected(
    environment,
):

    with pytest.raises(
        ClaimResolutionHistoryError,
        match="task is missing",
    ):

        persist(
            environment,
            make_record(),
        )


def test_history_account_mismatch_rejected(
    environment,
    resolution_record,
):

    with pytest.raises(
        ClaimResolutionHistoryError,
        match="identity mismatch",
    ):

        persist(
            environment,
            replace(
                resolution_record,
                account_id="other-account",
            ),
        )


def test_history_state_mismatch_rejected(
    environment,
    resolution_record,
):

    modified = replace(
        resolution_record,
        outcome=(
            ClaimResolutionOutcome.COMPLETED_PRESERVED
        ),
        resulting_state=RotationState.COMPLETED,
    )

    with pytest.raises(
        ClaimResolutionHistoryError,
        match="state mismatch",
    ):

        persist(
            environment,
            modified,
        )


def test_history_timestamp_mismatch_rejected(
    environment,
    resolution_record,
):

    modified = replace(
        resolution_record,
        resolved_at=datetime(
            2000, 1, 1,
            tzinfo=timezone.utc,
        ),
    )

    with pytest.raises(
        ClaimResolutionHistoryError,
        match="timestamps",
    ):

        persist(
            environment,
            modified,
        )


def test_history_transaction_rollback(
    environment,
    resolution_record,
):

    journal = environment["journal"]

    with pytest.raises(
        RuntimeError,
        match="Simulated transaction failure",
    ):

        with journal._connection() as connection:

            connection.execute("BEGIN IMMEDIATE")

            insert_resolution(
                connection,
                journal._require_key(),
                resolution_record,
            )

            raise RuntimeError(
                "Simulated transaction failure"
            )

    assert read(
        environment,
        EXECUTION_ID,
    ) is None


@pytest.mark.parametrize(
    "operation",
    ["initialize", "read", "insert"],
)
def test_active_transaction_required(operation):

    connection = sqlite3.connect(":memory:")

    try:

        with pytest.raises(
            ClaimResolutionHistoryError,
            match="active transaction",
        ):

            if operation == "initialize":

                initialize_claim_history(connection)

            elif operation == "read":

                read_resolution(
                    connection,
                    KEY,
                    EXECUTION_ID,
                )

            else:

                insert_resolution(
                    connection,
                    KEY,
                    make_record(),
                )

    finally:

        connection.close()
