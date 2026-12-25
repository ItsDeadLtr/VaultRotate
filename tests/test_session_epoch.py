from types import SimpleNamespace

import pytest

from vaultrotate.storage.vault import Vault

from vaultrotate.storage.recovery_journal import (
    RecoveryJournal,
)

from vaultrotate.storage.rotation_preferences_store import (
    RotationPreferencesStore,
)

from vaultrotate.core.rotation_session import (
    RotationSessionController,
    RotationSessionError,
    SessionState,
)


MASTER = "Dummy-Master-Password!2026"
WRONG = "Incorrect-Dummy-Password!2026"


class FakeBatchEngine:

    def __init__(self, journal):

        self._versions = SimpleNamespace(
            _journal=journal
        )

        self.calls = []
        self.callback = None

    def run(
        self,
        *,
        mode,
        max_accounts,
        cancellation_callback,
    ):

        self.calls.append(
            (mode, max_accounts)
        )

        if self.callback is not None:

            return self.callback(
                cancellation_callback
            )

        return "completed"


@pytest.fixture
def environment(tmp_path):

    vault = Vault(tmp_path / "vault.db")
    vault.create(MASTER)

    journal = RecoveryJournal(
        vault,
        vault.path,
    )

    journal.initialize()

    preferences = RotationPreferencesStore(
        journal
    )

    preferences.initialize()

    engine = FakeBatchEngine(journal)

    controller = RotationSessionController(
        vault,
        preferences,
        engine,
    )

    yield {
        "vault": vault,
        "journal": journal,
        "preferences": preferences,
        "engine": engine,
        "controller": controller,
    }

    vault.lock()


def test_initial_epoch(tmp_path):

    vault = Vault(tmp_path / "empty.db")

    assert vault.session_epoch == 0
    assert not vault.is_unlocked


def test_creation_advances_epoch(tmp_path):

    vault = Vault(tmp_path / "empty.db")

    previous = vault.session_epoch

    vault.create(MASTER)

    assert vault.session_epoch > previous
    assert vault.is_unlocked


def test_lock_advances_epoch(environment):

    vault = environment["vault"]

    previous = vault.session_epoch

    vault.lock()

    assert vault.session_epoch > previous
    assert not vault.is_unlocked


def test_repeated_lock_advances_epoch(environment):

    vault = environment["vault"]

    vault.lock()

    previous = vault.session_epoch

    vault.lock()

    assert vault.session_epoch > previous


def test_unlock_advances_epoch(environment):

    vault = environment["vault"]

    vault.lock()

    previous = vault.session_epoch

    assert vault.unlock(MASTER)

    assert vault.session_epoch > previous


def test_failed_unlock_advances_epoch(environment):

    vault = environment["vault"]

    previous = vault.session_epoch

    assert not vault.unlock(WRONG)

    assert vault.session_epoch > previous
    assert not vault.is_unlocked


def test_unlock_while_unlocked_changes_session(
    environment,
):

    vault = environment["vault"]

    previous = vault.session_epoch

    assert vault.unlock(MASTER)

    assert vault.session_epoch > previous
    assert vault.is_unlocked


def test_session_snapshot(environment):

    vault = environment["vault"]

    assert vault.session_snapshot() == (
        vault.session_epoch,
        True,
    )


def test_locked_session_snapshot(environment):

    vault = environment["vault"]

    vault.lock()

    epoch, unlocked = vault.session_snapshot()

    assert epoch == vault.session_epoch
    assert unlocked is False


def test_current_session_validation(environment):

    vault = environment["vault"]

    assert vault.is_current_session(
        vault.session_epoch
    )


def test_locked_session_is_invalid(environment):

    vault = environment["vault"]

    vault.lock()

    assert not vault.is_current_session(
        vault.session_epoch
    )


def test_previous_session_is_invalid(environment):

    vault = environment["vault"]

    previous = vault.session_epoch

    vault.lock()
    assert vault.unlock(MASTER)

    assert not vault.is_current_session(previous)


@pytest.mark.parametrize(
    "value",
    [None, True, False, "1", 1.0],
)
def test_invalid_epoch_types(environment, value):

    assert not environment[
        "vault"
    ].is_current_session(value)


def test_authorization_bound_to_epoch(environment):

    authorization = environment[
        "controller"
    ].authorize(confirmed=True)

    assert (
        authorization.session_epoch
        == environment["vault"].session_epoch
    )


def test_lock_unlock_invalidates_authorization(
    environment,
):

    controller = environment["controller"]
    vault = environment["vault"]

    authorization = controller.authorize(
        confirmed=True
    )

    vault.lock()
    assert vault.unlock(MASTER)

    with pytest.raises(RotationSessionError):

        controller.run(authorization)

    assert environment["engine"].calls == []


def test_failed_unlock_invalidates_authorization(
    environment,
):

    controller = environment["controller"]
    vault = environment["vault"]

    authorization = controller.authorize(
        confirmed=True
    )

    assert not vault.unlock(WRONG)
    assert vault.unlock(MASTER)

    with pytest.raises(RotationSessionError):

        controller.run(authorization)

    assert environment["engine"].calls == []


def test_stale_authorization_state_becomes_idle(
    environment,
):

    controller = environment["controller"]
    vault = environment["vault"]

    controller.authorize(confirmed=True)

    vault.lock()
    assert vault.unlock(MASTER)

    assert controller.state == SessionState.IDLE


def test_new_authorization_after_unlock(
    environment,
):

    controller = environment["controller"]
    vault = environment["vault"]

    first = controller.authorize(
        confirmed=True
    )

    vault.lock()
    assert vault.unlock(MASTER)

    second = controller.authorize(
        confirmed=True
    )

    assert first.session_epoch != second.session_epoch

    assert controller.run(second) == "completed"


def test_lock_unlock_during_batch_cancels(
    environment,
):

    controller = environment["controller"]
    vault = environment["vault"]

    def callback(cancelled):

        assert not cancelled()

        vault.lock()
        assert vault.unlock(MASTER)

        assert cancelled()

        return "cancelled"

    environment["engine"].callback = callback

    authorization = controller.authorize(
        confirmed=True
    )

    assert controller.run(authorization) == "cancelled"


def test_session_cancellation_is_sticky(
    environment,
):

    controller = environment["controller"]
    vault = environment["vault"]

    def callback(cancelled):

        vault.lock()

        assert cancelled()
        assert vault.unlock(MASTER)

        assert cancelled()
        assert cancelled()

        return "cancelled"

    environment["engine"].callback = callback

    authorization = controller.authorize(
        confirmed=True
    )

    assert controller.run(authorization) == "cancelled"


def test_session_change_sets_cancelling_state(
    environment,
):

    controller = environment["controller"]
    vault = environment["vault"]

    def callback(cancelled):

        vault.lock()
        assert vault.unlock(MASTER)

        assert controller.state == SessionState.CANCELLING
        assert cancelled()

        return "cancelled"

    environment["engine"].callback = callback

    authorization = controller.authorize(
        confirmed=True
    )

    controller.run(authorization)

    assert controller.state == SessionState.IDLE


def test_cannot_authorize_until_cancelled_batch_exits(
    environment,
):

    controller = environment["controller"]
    vault = environment["vault"]

    def callback(cancelled):

        vault.lock()
        assert vault.unlock(MASTER)

        with pytest.raises(RotationSessionError):

            controller.authorize(
                confirmed=True
            )

        assert cancelled()

        return "cancelled"

    environment["engine"].callback = callback

    authorization = controller.authorize(
        confirmed=True
    )

    controller.run(authorization)

    assert controller.state == SessionState.IDLE


def test_session_change_during_authorization(
    environment,
    monkeypatch,
):

    controller = environment["controller"]
    vault = environment["vault"]

    store = environment["preferences"]

    original_load = store.load

    def changed_session_load():

        result = original_load()

        vault.lock()
        assert vault.unlock(MASTER)

        return result

    monkeypatch.setattr(
        store,
        "load",
        changed_session_load,
    )

    with pytest.raises(RotationSessionError):

        controller.authorize(
            confirmed=True
        )

    assert controller.state == SessionState.IDLE
    assert environment["engine"].calls == []


def test_session_change_during_execution_validation(
    environment,
    monkeypatch,
):

    controller = environment["controller"]
    vault = environment["vault"]

    store = environment["preferences"]

    authorization = controller.authorize(
        confirmed=True
    )

    original_load = store.load

    def changed_session_load():

        result = original_load()

        vault.lock()
        assert vault.unlock(MASTER)

        return result

    monkeypatch.setattr(
        store,
        "load",
        changed_session_load,
    )

    with pytest.raises(RotationSessionError):

        controller.run(authorization)

    assert environment["engine"].calls == []
    assert controller.state == SessionState.IDLE


def test_fresh_batch_after_session_cancellation(
    environment,
):

    controller = environment["controller"]
    vault = environment["vault"]
    engine = environment["engine"]

    def callback(cancelled):

        vault.lock()
        assert vault.unlock(MASTER)

        assert cancelled()

        return "cancelled"

    engine.callback = callback

    first = controller.authorize(
        confirmed=True
    )

    assert controller.run(first) == "cancelled"

    engine.callback = None

    second = controller.authorize(
        confirmed=True
    )

    assert controller.run(second) == "completed"


def test_failed_unlock_during_batch_cancels(
    environment,
):

    controller = environment["controller"]
    vault = environment["vault"]

    def callback(cancelled):

        assert not vault.unlock(WRONG)

        assert cancelled()

        assert vault.unlock(MASTER)

        assert cancelled()

        return "cancelled"

    environment["engine"].callback = callback

    authorization = controller.authorize(
        confirmed=True
    )

    assert controller.run(authorization) == "cancelled"
