import secrets

from dataclasses import dataclass, field
from enum import Enum
from threading import Event, Lock
from time import monotonic

from vaultrotate.core.rotation_preferences import (
    RotationPreferences,
)


class RotationSessionError(RuntimeError):
    pass


class SessionState(str, Enum):

    IDLE = "Idle"
    AUTHORIZED = "Authorized"
    RUNNING = "Running"
    CANCELLING = "Cancelling"


@dataclass(frozen=True)
class BatchAuthorization:

    token: str = field(repr=False)

    preferences: RotationPreferences

    issued_at: float
    expires_at: float

    session_epoch: int = field(
        default=-1,
        repr=False,
    )


class RotationSessionController:

    AUTHORIZATION_TTL = 60

    def __init__(
        self,
        vault,
        preferences_store,
        batch_engine,
        *,
        clock=monotonic,
    ):

        journal = preferences_store._journal

        if (
            journal._vault is not vault
            or batch_engine._versions._journal
            is not journal
        ):

            raise RotationSessionError(
                "Rotation session vault mismatch."
            )

        if not callable(clock):

            raise RotationSessionError(
                "Invalid session clock."
            )

        self._vault = vault
        self._preferences = preferences_store
        self._engine = batch_engine
        self._clock = clock

        self._lock = Lock()
        self._cancel_event = Event()

        self._authorization = None
        self._running_epoch = None

        self._state = SessionState.IDLE

    def _require_unlocked(self):

        epoch, unlocked = (
            self._vault.session_snapshot()
        )

        if not unlocked:

            raise RotationSessionError(
                "Vault must be unlocked."
            )

        return epoch

    def _require_current_session(self, epoch):

        if not self._vault.is_current_session(epoch):

            raise RotationSessionError(
                "Vault session changed. "
                "New confirmation required."
            )

    def _clear_authorization(self):

        self._authorization = None
        self._state = SessionState.IDLE

    def _expire_authorization(self):

        authorization = self._authorization

        if authorization is None:
            return

        if (
            self._clock() >= authorization.expires_at
            or not self._vault.is_current_session(
                authorization.session_epoch
            )
        ):

            self._clear_authorization()

    def _check_running_session(self):

        if self._state not in {
            SessionState.RUNNING,
            SessionState.CANCELLING,
        }:

            return

        if not self._vault.is_current_session(
            self._running_epoch
        ):

            self._cancel_event.set()
            self._state = SessionState.CANCELLING

    @property
    def state(self):

        with self._lock:

            self._expire_authorization()
            self._check_running_session()

            return self._state

    @property
    def is_running(self):

        return self.state in {
            SessionState.RUNNING,
            SessionState.CANCELLING,
        }

    def authorize(self, *, confirmed=False):

        if confirmed is not True:

            raise RotationSessionError(
                "Explicit batch confirmation required."
            )

        with self._lock:

            self._expire_authorization()
            self._check_running_session()

            if self._state in {
                SessionState.RUNNING,
                SessionState.CANCELLING,
            }:

                raise RotationSessionError(
                    "A rotation batch is already active."
                )

            self._clear_authorization()

            epoch = self._require_unlocked()

            preferences = self._preferences.load()

            now = self._clock()

            self._require_current_session(epoch)

            authorization = BatchAuthorization(
                token=secrets.token_urlsafe(32),
                preferences=preferences,
                issued_at=now,
                expires_at=(
                    now + self.AUTHORIZATION_TTL
                ),
                session_epoch=epoch,
            )

            self._require_current_session(epoch)

            self._authorization = authorization
            self._state = SessionState.AUTHORIZED

            return authorization

    def revoke(self):

        with self._lock:

            if self._state in {
                SessionState.RUNNING,
                SessionState.CANCELLING,
            }:

                self._cancel_event.set()
                self._state = SessionState.CANCELLING

                return

            self._clear_authorization()

    def cancel(self):

        with self._lock:

            self._expire_authorization()

            if self._state in {
                SessionState.RUNNING,
                SessionState.CANCELLING,
            }:

                self._cancel_event.set()
                self._state = SessionState.CANCELLING

                return True

            if self._state == SessionState.AUTHORIZED:

                self._clear_authorization()

                return True

            return False

    def _should_cancel(self):

        with self._lock:

            self._check_running_session()

            return (
                self._cancel_event.is_set()
                or self._state != SessionState.RUNNING
                or not self._vault.is_current_session(
                    self._running_epoch
                )
            )

    def run(self, authorization):

        with self._lock:

            self._expire_authorization()

            if self._state != SessionState.AUTHORIZED:

                raise RotationSessionError(
                    "No valid batch authorization."
                )

            expected = self._authorization

            # Authorizations are always single-use.

            self._clear_authorization()

            self._require_unlocked()

            if (
                not isinstance(
                    authorization,
                    BatchAuthorization,
                )
                or authorization is not expected
            ):

                raise RotationSessionError(
                    "Invalid batch authorization."
                )

            self._require_current_session(
                expected.session_epoch
            )

            current_preferences = (
                self._preferences.load()
            )

            if (
                current_preferences
                != expected.preferences
            ):

                raise RotationSessionError(
                    "Rotation preferences changed. "
                    "New confirmation required."
                )

            if self._clock() >= expected.expires_at:

                raise RotationSessionError(
                    "Batch authorization expired."
                )

            self._require_current_session(
                expected.session_epoch
            )

            self._cancel_event.clear()

            self._running_epoch = (
                expected.session_epoch
            )

            self._state = SessionState.RUNNING

        try:

            if self._should_cancel():

                raise RotationSessionError(
                    "Rotation session became invalid "
                    "before execution."
                )

            return self._engine.run(
                mode=expected.preferences.mode,
                max_accounts=(
                    expected.preferences.max_accounts
                ),
                cancellation_callback=(
                    self._should_cancel
                ),
            )

        finally:

            with self._lock:

                self._authorization = None
                self._running_epoch = None

                self._cancel_event.clear()

                self._state = SessionState.IDLE
