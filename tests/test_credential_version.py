import sqlite3

import pytest

from pydantic import SecretStr

from vaultrotate.core.models import Credential

from vaultrotate.storage.vault import Vault
from vaultrotate.storage.credentials import CredentialStore

from vaultrotate.storage.credential_version import (
    CredentialVersion,
    CredentialVersionError,
    CredentialVersionTracker,
    VersionStatus,
    fingerprint_ciphertext,
    require_matching_version,
)


MASTER = "Dummy-Master-Password!2026"
ORIGINAL = "Dummy-Original-Password!2026"
REPLACEMENT = "Dummy-Replacement-Password!2026"


@pytest.fixture
def environment(tmp_path):

    path = tmp_path / "vault.db"

    vault = Vault(path)
    vault.create(MASTER)

    store = CredentialStore(vault)

    credential = Credential(
        name="Demo Account",
        url="https://example.invalid",
        username="dummy-user",
        password=ORIGINAL,
    )

    store.add(credential)

    tracker = CredentialVersionTracker(
        vault
    )

    yield vault, path, store, credential, tracker

    vault.lock()


def test_capture_version(environment):

    _, _, _, credential, tracker = environment

    version = tracker.capture(
        credential.id
    )

    assert version.account_id == credential.id
    assert len(version.fingerprint) == 64


def test_unchanged_version(environment):

    _, _, _, credential, tracker = environment

    expected = tracker.capture(
        credential.id
    )

    result = tracker.compare(expected)

    assert result.status == VersionStatus.MATCH
    assert result.matches


def test_repeat_capture(environment):

    _, _, _, credential, tracker = environment

    first = tracker.capture(credential.id)
    second = tracker.capture(credential.id)

    assert first == second


def test_password_change_detected(environment):

    _, _, store, credential, tracker = environment

    expected = tracker.capture(
        credential.id
    )

    updated = credential.model_copy(
        update={
            "password": SecretStr(REPLACEMENT)
        }
    )

    store.update(updated)

    result = tracker.compare(expected)

    assert result.status == VersionStatus.CHANGED
    assert result.requires_attention


def test_username_change_detected(environment):

    _, _, store, credential, tracker = environment

    expected = tracker.capture(
        credential.id
    )

    updated = credential.model_copy(
        update={
            "username": "different-user"
        }
    )

    store.update(updated)

    assert (
        tracker.compare(expected).status
        == VersionStatus.CHANGED
    )


def test_website_change_detected(environment):

    _, _, store, credential, tracker = environment

    expected = tracker.capture(
        credential.id
    )

    updated = credential.model_copy(
        update={
            "url": "https://different.example.invalid"
        }
    )

    store.update(updated)

    assert (
        tracker.compare(expected).status
        == VersionStatus.CHANGED
    )


def test_metadata_change_detected(environment):

    _, _, store, credential, tracker = environment

    expected = tracker.capture(
        credential.id
    )

    updated = credential.model_copy(
        update={
            "name": "Updated Demo Account"
        }
    )

    store.update(updated)

    assert not tracker.compare(expected).matches


def test_deleted_credential_detected(environment):

    _, _, store, credential, tracker = environment

    expected = tracker.capture(
        credential.id
    )

    store.delete(credential.id)

    result = tracker.compare(expected)

    assert result.status == VersionStatus.MISSING
    assert result.requires_attention


def test_missing_credential_capture(environment):

    *_, tracker = environment

    with pytest.raises(CredentialVersionError):

        tracker.capture("missing-account")


def test_locked_vault_blocks_capture(environment):

    vault, _, _, credential, tracker = environment

    vault.lock()

    with pytest.raises(PermissionError):

        tracker.capture(credential.id)


def test_locked_vault_blocks_comparison(environment):

    vault, _, _, credential, tracker = environment

    expected = tracker.capture(
        credential.id
    )

    vault.lock()

    with pytest.raises(PermissionError):

        tracker.compare(expected)


def test_fingerprint_deterministic():

    encrypted = b"x" * 64

    assert (
        fingerprint_ciphertext(encrypted)
        == fingerprint_ciphertext(encrypted)
    )


def test_different_ciphertext():

    assert (
        fingerprint_ciphertext(b"x" * 64)
        != fingerprint_ciphertext(b"y" * 64)
    )


@pytest.mark.parametrize(
    "data",
    [
        None,
        "",
        b"",
        b"x" * 10,
    ],
)
def test_invalid_ciphertext(data):

    with pytest.raises(CredentialVersionError):

        fingerprint_ciphertext(data)


def test_password_not_exposed(environment):

    _, _, _, credential, tracker = environment

    expected = tracker.capture(
        credential.id
    )

    assert ORIGINAL not in repr(expected)


def test_transaction_validation(environment):

    _, path, _, credential, tracker = environment

    expected = tracker.capture(
        credential.id
    )

    connection = sqlite3.connect(path)

    try:

        connection.execute("BEGIN IMMEDIATE")

        result = require_matching_version(
            connection,
            expected,
        )

        assert result.matches

        connection.rollback()

    finally:
        connection.close()


def test_stale_transaction_rejected(environment):

    _, path, store, credential, tracker = environment

    expected = tracker.capture(
        credential.id
    )

    updated = credential.model_copy(
        update={
            "password": SecretStr(REPLACEMENT)
        }
    )

    store.update(updated)

    connection = sqlite3.connect(path)

    try:

        connection.execute("BEGIN IMMEDIATE")

        with pytest.raises(CredentialVersionError):

            require_matching_version(
                connection,
                expected,
            )

        connection.rollback()

    finally:
        connection.close()


def test_transaction_required(environment):

    _, path, _, credential, tracker = environment

    expected = tracker.capture(
        credential.id
    )

    connection = sqlite3.connect(path)

    try:

        with pytest.raises(CredentialVersionError):

            require_matching_version(
                connection,
                expected,
            )

    finally:
        connection.close()


def test_invalid_expected_version(environment):

    *_, tracker = environment

    with pytest.raises(CredentialVersionError):

        tracker.compare("invalid")


def test_other_account_changes_unrelated(environment):

    _, _, store, credential, tracker = environment

    expected = tracker.capture(
        credential.id
    )

    second = Credential(
        name="Second Account",
        url="https://second.example.invalid",
        username="second-user",
        password=REPLACEMENT,
    )

    store.add(second)

    assert tracker.compare(expected).matches


def test_version_survives_restart(environment):

    vault, path, _, credential, tracker = environment

    expected = tracker.capture(
        credential.id
    )

    vault.lock()

    reopened = Vault(path)
    reopened.unlock(MASTER)

    try:

        restored = CredentialVersionTracker(
            reopened
        )

        assert restored.compare(expected).matches

    finally:
        reopened.lock()
