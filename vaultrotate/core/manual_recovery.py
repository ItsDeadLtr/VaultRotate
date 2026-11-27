from dataclasses import dataclass, field
from enum import Enum

from pydantic import SecretStr

from vaultrotate.core.rotation import RotationState

from vaultrotate.security.recovery_crypto import (
    MAX_PASSWORD_BYTES,
)


class ManualRecoveryError(RuntimeError):
    pass


class ManualRecoveryOutcome(str, Enum):

    ORIGINAL_CONFIRMED = "Original password confirmed"

    REPLACEMENT_CONFIRMED = "Replacement password confirmed"

    MANUALLY_RESET = "Password manually reset"

    UNKNOWN = "Password status unknown"


RECOVERABLE_STATES = frozenset({

    RotationState.GENERATED,

    RotationState.RECOVERY_REQUIRED,

    RotationState.CHANGED,

    RotationState.VERIFIED,

})


@dataclass(frozen=True)
class ManualRecoveryRequest:

    task_id: str

    outcome: ManualRecoveryOutcome

    confirmed: bool = False

    new_password: SecretStr | None = field(
        default=None,
        repr=False,
    )

    def __post_init__(self):

        if (
            not isinstance(self.task_id, str)
            or not self.task_id.strip()
            or len(self.task_id) > 256
        ):

            raise ManualRecoveryError(
                "Invalid recovery task identifier."
            )

        if not isinstance(
            self.outcome,
            ManualRecoveryOutcome,
        ):

            raise ManualRecoveryError(
                "Invalid manual recovery outcome."
            )

        if type(self.confirmed) is not bool:

            raise ManualRecoveryError(
                "Invalid recovery confirmation."
            )

        if (
            self.outcome
            == ManualRecoveryOutcome.MANUALLY_RESET
        ):

            if not isinstance(
                self.new_password,
                SecretStr,
            ):

                raise ManualRecoveryError(
                    "A manually reset password is required."
                )

            password = (
                self.new_password.get_secret_value()
            )

            if not password:

                raise ManualRecoveryError(
                    "The new password cannot be empty."
                )

            try:

                size = len(
                    password.encode("utf-8")
                )

            except UnicodeError:

                raise ManualRecoveryError(
                    "Invalid password encoding."
                ) from None

            finally:

                password = None

            if size > MAX_PASSWORD_BYTES:

                raise ManualRecoveryError(
                    "The new password exceeds the size limit."
                )

        elif self.new_password is not None:

            raise ManualRecoveryError(
                "Unexpected manually supplied password."
            )

    @property
    def can_reconcile(self):

        return (
            self.confirmed is True
            and self.outcome
            != ManualRecoveryOutcome.UNKNOWN
        )

    def require_confirmation(self):

        if not self.can_reconcile:

            raise ManualRecoveryError(
                "A confirmed password outcome is required. "
                "Recovery information must be preserved."
            )


@dataclass(frozen=True)
class ManualRecoveryResult:

    task_id: str

    account_id: str

    outcome: ManualRecoveryOutcome

    state: RotationState

    credential_updated: bool

    recovery_resolved: bool

    @property
    def automatically_verified(self):

        return False

    @property
    def user_confirmed(self):

        return (
            self.recovery_resolved
            and self.outcome
            != ManualRecoveryOutcome.UNKNOWN
        )
