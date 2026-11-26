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

        self._state = SessionState.IDLE

    def _require_unlocked(self):

        if not self._vault.is_unlocked:

            raise RotationSessionError(
                "Vault must be unlocked."
            )

    def _clear_authorization(self):

        self._authorization = None

        self._state = SessionState.IDLE

    def _expire_authorization(self):

        if (
            self._authorization is not None
            and self._clock()
            >= self._authorization.expires_at
        ):

            self._clear_authorization()

    @property
    def state(self):

        with self._lock:

            self._expire_authorization()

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

            if self._state in {
                SessionState.RUNNING,
                SessionState.CANCELLING,
            }:

                raise RotationSessionError(
                    "A rotation batch is already active."
                )

            self._clear_authorization()

            self._require_unlocked()

            preferences = self._preferences.load()

            now = self._clock()

            authorization = BatchAuthorization(
                token=secrets.token_urlsafe(32),
                preferences=preferences,
                issued_at=now,
                expires_at=(
                    now + self.AUTHORIZATION_TTL
                ),
            )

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

        return (
            self._cancel_event.is_set()
            or not self._vault.is_unlocked
        )

    def run(self, authorization):

        with self._lock:

            self._expire_authorization()

            if self._state != SessionState.AUTHORIZED:

                raise RotationSessionError(
                    "No valid batch authorization."
                )

            expected = self._authorization

            # Consume the authorization even if
            # validation or execution fails.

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

            if (
                self._clock()
                >= expected.expires_at
            ):

                raise RotationSessionError(
                    "Batch authorization expired."
                )

            self._cancel_event.clear()

            self._state = SessionState.RUNNING

        try:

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

                self._cancel_event.clear()

                self._state = SessionState.IDLE
