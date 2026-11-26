from dataclasses import dataclass
from enum import Enum

from vaultrotate.core.authentication_challenge import (
    ChallengeType,
    ChallengeStage,
)


class AdapterResultError(ValueError):
    pass


class AdapterOutcome(str, Enum):

    AUTHENTICATED = "Authenticated"
    CHALLENGE = "Authentication challenge"
    UNCERTAIN = "Uncertain outcome"
    ERROR = "Adapter error"


@dataclass(frozen=True)
class AdapterResult:

    outcome: AdapterOutcome

    challenge_type: ChallengeType | None = None
    stage: ChallengeStage | None = None

    def __post_init__(self):

        if not isinstance(
            self.outcome,
            AdapterOutcome,
        ):
            raise AdapterResultError(
                "Invalid adapter outcome."
            )

        if self.outcome == AdapterOutcome.CHALLENGE:

            if not isinstance(
                self.challenge_type,
                ChallengeType,
            ):
                raise AdapterResultError(
                    "Challenge type is required."
                )

            if not isinstance(
                self.stage,
                ChallengeStage,
            ):
                raise AdapterResultError(
                    "Challenge stage is required."
                )

        elif (
            self.challenge_type is not None
            or self.stage is not None
        ):
            raise AdapterResultError(
                "Unexpected challenge metadata."
            )

    @classmethod
    def authenticated(cls):

        return cls(
            outcome=AdapterOutcome.AUTHENTICATED,
        )

    @classmethod
    def challenge(
        cls,
        challenge_type,
        stage=ChallengeStage.LOGIN,
    ):

        return cls(
            outcome=AdapterOutcome.CHALLENGE,
            challenge_type=challenge_type,
            stage=stage,
        )

    @classmethod
    def uncertain(cls):

        return cls(
            outcome=AdapterOutcome.UNCERTAIN,
        )

    @classmethod
    def error(cls):

        return cls(
            outcome=AdapterOutcome.ERROR,
        )
