from dataclasses import replace
from types import SimpleNamespace

import pytest

from vaultrotate.core.authentication_challenge import (
    RotationMode,
)

from vaultrotate.core.rotation_preferences import (
    RotationPreferences,
)

from vaultrotate.core.rotation_session import (
    RotationSessionController,
    RotationSessionError,
    SessionState,
)

from vaultrotate.storage.vault import Vault

from vaultrotate.storage.recovery_journal import (
    RecoveryJournal,
)

from vaultrotate.storage.rotation_preferences_store import (
    RotationPreferencesStore,
)


MASTER = "Dummy-Master-Password!2026"


class FakeClock:

    def __init__(self):

        self.value = 100.0

    def __call__(self):

        return self.value

    def advance(self, seconds):

        self.value += seconds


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

        return "simulated-batch-completed"


@pytest.fixture
def environment(tmp_path):

    path = tmp_path / "vault.db"

    vault = Vault(path)

    vault.create(MASTER)

    journal = RecoveryJournal(vault, path)

    journal.initialize()

    preferences = RotationPreferencesStore(
        journal
    )

    preferences.initialize()

    engine = FakeBatchEngine(journal)

    clock = FakeClock()

    controller = RotationSessionController(
        vault,
        preferences,
        engine,
        clock=clock,
    )

    yield {
        "vault": vault,
        "journal": journal,
        "preferences": preferences,
        "engine": engine,
        "clock": clock,
        "controller": controller,
    }

    vault.lock()


def test_initial_state(environment):

    controller = environment["controller"]

    assert controller.state == SessionState.IDLE
    assert not controller.is_running

    assert environment["engine"].calls == []


@pytest.mark.parametrize(
    "confirmation",
    [False, None, 1, "yes"],
)
def test_explicit_confirmation_required(
    environment,
    confirmation,
):

    with pytest.raises(RotationSessionError):

        environment["controller"].authorize(
            confirmed=confirmation
        )


def test_successful_authorization(environment):

    controller = environment["controller"]

    authorization = controller.authorize(
        confirmed=True
    )

    assert controller.state == SessionState.AUTHORIZED

    assert (
        authorization.preferences
        == RotationPreferences()
    )


def test_authorization_does_not_start_batch(
    environment,
):

    environment["controller"].authorize(
        confirmed=True
    )

    assert environment["engine"].calls == []


def test_authorized_batch_execution(environment):

    controller = environment["controller"]

    authorization = controller.authorize(
        confirmed=True
    )

    result = controller.run(authorization)

    assert result == "simulated-batch-completed"

    assert (
        environment["engine"].calls
        == [(RotationMode.ATTENDED, 25)]
    )

    assert controller.state == SessionState.IDLE


def test_execution_without_authorization(
    environment,
):

    with pytest.raises(RotationSessionError):

        environment["controller"].run(None)

    assert environment["engine"].calls == []


def test_authorization_single_use(environment):

    controller = environment["controller"]

    authorization = controller.authorize(
        confirmed=True
    )

    controller.run(authorization)

    with pytest.raises(RotationSessionError):

        controller.run(authorization)

    assert len(environment["engine"].calls) == 1


def test_authorization_expiration(environment):

    controller = environment["controller"]

    authorization = controller.authorize(
        confirmed=True
    )

    environment["clock"].advance(61)

    with pytest.raises(RotationSessionError):

        controller.run(authorization)

    assert controller.state == SessionState.IDLE

    assert environment["engine"].calls == []


def test_exact_expiration_boundary(environment):

    controller = environment["controller"]

    authorization = controller.authorize(
        confirmed=True
    )

    environment["clock"].advance(60)

    with pytest.raises(RotationSessionError):

        controller.run(authorization)


def test_authorization_before_expiration(
    environment,
):

    controller = environment["controller"]

    authorization = controller.authorize(
        confirmed=True
    )

    environment["clock"].advance(59)

    assert (
        controller.run(authorization)
        == "simulated-batch-completed"
    )


def test_authorization_duration(environment):

    authorization = (
        environment["controller"].authorize(
            confirmed=True
        )
    )

    assert (
        authorization.expires_at
        - authorization.issued_at
        == 60
    )


def test_authorization_revoked(environment):

    controller = environment["controller"]

    authorization = controller.authorize(
        confirmed=True
    )

    controller.revoke()

    assert controller.state == SessionState.IDLE

    with pytest.raises(RotationSessionError):

        controller.run(authorization)


def test_new_authorization_replaces_old(
    environment,
):

    controller = environment["controller"]

    first = controller.authorize(
        confirmed=True
    )

    second = controller.authorize(
        confirmed=True
    )

    assert first.token != second.token

    with pytest.raises(RotationSessionError):

        controller.run(first)

    assert environment["engine"].calls == []


def test_forged_authorization_rejected(environment):

    controller = environment["controller"]

    authorization = controller.authorize(
        confirmed=True
    )

    forged = replace(
        authorization,
        token="forged-token",
    )

    with pytest.raises(RotationSessionError):

        controller.run(forged)


def test_copied_authorization_rejected(environment):

    controller = environment["controller"]

    authorization = controller.authorize(
        confirmed=True
    )

    copied = replace(authorization)

    assert copied == authorization
    assert copied is not authorization

    with pytest.raises(RotationSessionError):

        controller.run(copied)


def test_preferences_change_invalidates_authorization(
    environment,
):

    controller = environment["controller"]

    authorization = controller.authorize(
        confirmed=True
    )

    environment["preferences"].save(
        RotationPreferences(
            mode=RotationMode.UNATTENDED,
            max_accounts=100,
        )
    )

    with pytest.raises(RotationSessionError):

        controller.run(authorization)

    assert environment["engine"].calls == []


def test_unattended_preferences_enforced(environment):

    environment["preferences"].save(
        RotationPreferences(
            mode=RotationMode.UNATTENDED,
            max_accounts=500,
        )
    )

    controller = environment["controller"]

    authorization = controller.authorize(
        confirmed=True
    )

    controller.run(authorization)

    assert environment["engine"].calls == [
        (RotationMode.UNATTENDED, 500)
    ]


def test_locked_vault_cannot_authorize(environment):

    environment["vault"].lock()

    with pytest.raises(RotationSessionError):

        environment["controller"].authorize(
            confirmed=True
        )


def test_locked_vault_invalidates_execution(
    environment,
):

    controller = environment["controller"]

    authorization = controller.authorize(
        confirmed=True
    )

    environment["vault"].lock()

    with pytest.raises(RotationSessionError):

        controller.run(authorization)

    assert environment["engine"].calls == []


def test_running_state(environment):

    controller = environment["controller"]

    def callback(cancelled):

        assert controller.is_running

        assert (
            controller.state
            == SessionState.RUNNING
        )

        assert not cancelled()

        return "completed"

    environment["engine"].callback = callback

    authorization = controller.authorize(
        confirmed=True
    )

    assert controller.run(authorization) == "completed"


def test_cancel_active_batch(environment):

    controller = environment["controller"]

    def callback(cancelled):

        assert not cancelled()

        assert controller.cancel()

        assert (
            controller.state
            == SessionState.CANCELLING
        )

        assert cancelled()

        return "cancelled"

    environment["engine"].callback = callback

    authorization = controller.authorize(
        confirmed=True
    )

    assert controller.run(authorization) == "cancelled"

    assert controller.state == SessionState.IDLE


def test_cancel_pending_authorization(environment):

    controller = environment["controller"]

    authorization = controller.authorize(
        confirmed=True
    )

    assert controller.cancel()

    with pytest.raises(RotationSessionError):

        controller.run(authorization)


def test_cancel_idle_session(environment):

    assert not environment["controller"].cancel()


def test_revoke_running_batch(environment):

    controller = environment["controller"]

    def callback(cancelled):

        controller.revoke()

        assert cancelled()

        return "cancelled"

    environment["engine"].callback = callback

    authorization = controller.authorize(
        confirmed=True
    )

    assert controller.run(authorization) == "cancelled"


def test_lock_during_batch_requests_cancellation(
    environment,
):

    controller = environment["controller"]

    def callback(cancelled):

        environment["vault"].lock()

        assert cancelled()

        return "cancelled"

    environment["engine"].callback = callback

    authorization = controller.authorize(
        confirmed=True
    )

    assert controller.run(authorization) == "cancelled"


def test_second_batch_cannot_authorize_while_running(
    environment,
):

    controller = environment["controller"]

    def callback(cancelled):

        with pytest.raises(RotationSessionError):

            controller.authorize(
                confirmed=True
            )

        return "completed"

    environment["engine"].callback = callback

    authorization = controller.authorize(
        confirmed=True
    )

    controller.run(authorization)


def test_overlapping_execution_rejected(environment):

    controller = environment["controller"]

    authorization = controller.authorize(
        confirmed=True
    )

    def callback(cancelled):

        with pytest.raises(RotationSessionError):

            controller.run(authorization)

        return "completed"

    environment["engine"].callback = callback

    controller.run(authorization)


def test_engine_exception_restores_idle_state(
    environment,
):

    controller = environment["controller"]

    def callback(cancelled):

        raise RuntimeError(
            "Simulated batch failure"
        )

    environment["engine"].callback = callback

    authorization = controller.authorize(
        confirmed=True
    )

    with pytest.raises(RuntimeError):

        controller.run(authorization)

    assert controller.state == SessionState.IDLE

    assert not controller.is_running


def test_failed_execution_consumes_authorization(
    environment,
):

    controller = environment["controller"]

    def callback(cancelled):

        raise RuntimeError(
            "Simulated failure"
        )

    environment["engine"].callback = callback

    authorization = controller.authorize(
        confirmed=True
    )

    with pytest.raises(RuntimeError):

        controller.run(authorization)

    with pytest.raises(RotationSessionError):

        controller.run(authorization)


def test_authorization_token_not_in_repr(environment):

    authorization = (
        environment["controller"].authorize(
            confirmed=True
        )
    )

    assert authorization.token not in repr(
        authorization
    )


def test_new_batch_after_cancellation(environment):

    controller = environment["controller"]

    first = controller.authorize(
        confirmed=True
    )

    controller.cancel()

    second = controller.authorize(
        confirmed=True
    )

    assert first.token != second.token

    assert (
        controller.run(second)
        == "simulated-batch-completed"
    )


def test_vault_session_mismatch(environment):

    different_engine = FakeBatchEngine(
        object()
    )

    with pytest.raises(RotationSessionError):

        RotationSessionController(
            environment["vault"],
            environment["preferences"],
            different_engine,
        )


def test_expired_authorization_state(environment):

    controller = environment["controller"]

    controller.authorize(
        confirmed=True
    )

    environment["clock"].advance(60)

    assert controller.state == SessionState.IDLE
