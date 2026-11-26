from dataclasses import dataclass

from vaultrotate.core.authentication_challenge import (
    RotationMode,
)


class RotationPreferencesError(ValueError):
    pass


@dataclass(frozen=True)
class RotationPreferences:

    mode: RotationMode = RotationMode.ATTENDED

    max_accounts: int = 25

    def __post_init__(self):

        if not isinstance(
            self.mode,
            RotationMode,
        ):

            raise RotationPreferencesError(
                "Invalid rotation mode."
            )

        if (
            type(self.max_accounts) is not int
            or not 1 <= self.max_accounts <= 10000
        ):

            raise RotationPreferencesError(
                "Invalid batch account limit."
            )

    @property
    def is_attended(self):

        return self.mode == RotationMode.ATTENDED

    @property
    def is_unattended(self):

        return self.mode == RotationMode.UNATTENDED

    @property
    def stop_on_rate_limit(self):

        return True

    @property
    def stop_on_uncertain_change(self):

        return True

    @property
    def retry_deferred_accounts(self):

        return False

    @property
    def auto_resume(self):

        return False

    @property
    def auto_start(self):

        return False

    @property
    def requires_confirmation(self):

        return True

    def to_dict(self):

        return {
            "version": 1,
            "mode": self.mode.value,
            "max_accounts": self.max_accounts,
        }

    @classmethod
    def from_dict(cls, data):

        if not isinstance(data, dict):

            raise RotationPreferencesError(
                "Invalid preferences data."
            )

        expected_fields = {
            "version",
            "mode",
            "max_accounts",
        }

        if set(data) != expected_fields:

            raise RotationPreferencesError(
                "Invalid preferences schema."
            )

        if (
            type(data["version"]) is not int
            or data["version"] != 1
        ):

            raise RotationPreferencesError(
                "Unsupported preferences version."
            )

        try:

            mode = RotationMode(
                data["mode"]
            )

        except (TypeError, ValueError):

            raise RotationPreferencesError(
                "Invalid stored rotation mode."
            ) from None

        return cls(
            mode=mode,
            max_accounts=data["max_accounts"],
        )
