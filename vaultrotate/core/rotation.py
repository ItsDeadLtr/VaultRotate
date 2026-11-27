from dataclasses import dataclass, replace
from datetime import datetime, timezone
from enum import Enum
from uuid import uuid4


class RotationState(str, Enum):
    PENDING = "Pending rotation"
    DEFERRED = "Deferred — action required"
    GENERATED = "Password generated"
    CHANGED = "Website password changed"
    VERIFIED = "Password verified"
    SAVED = "Vault updated"
    COMPLETED = "Rotation completed"
    MANUALLY_RECONCILED = "Manually reconciled"
    CANCELLED = "Cancelled"
    FAILED = "Failed"
    RECOVERY_REQUIRED = "Recovery required"


class RotationTransitionError(ValueError):
    pass


ALLOWED_TRANSITIONS = {
    RotationState.PENDING: frozenset({
        RotationState.DEFERRED,
        RotationState.GENERATED,
        RotationState.CANCELLED,
        RotationState.FAILED,
    }),

    RotationState.GENERATED: frozenset({
        RotationState.CHANGED,
        RotationState.CANCELLED,
        RotationState.FAILED,
        RotationState.RECOVERY_REQUIRED,
    }),

    RotationState.CHANGED: frozenset({
        RotationState.VERIFIED,
        RotationState.RECOVERY_REQUIRED,
    }),

    RotationState.VERIFIED: frozenset({
        RotationState.SAVED,
        RotationState.RECOVERY_REQUIRED,
    }),

    RotationState.SAVED: frozenset({
        RotationState.COMPLETED,
    }),

    RotationState.RECOVERY_REQUIRED: frozenset({
        RotationState.CHANGED,
        RotationState.VERIFIED,
    }),

    RotationState.COMPLETED: frozenset(),
    RotationState.MANUALLY_RECONCILED: frozenset(),
    RotationState.CANCELLED: frozenset(),
    RotationState.FAILED: frozenset(),
    RotationState.DEFERRED: frozenset({
        RotationState.PENDING,
        RotationState.CANCELLED,
    }),
}


TERMINAL_STATES = frozenset({
    RotationState.MANUALLY_RECONCILED,
    RotationState.COMPLETED,
    RotationState.CANCELLED,
    RotationState.FAILED,
})


def utc_now():
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class RotationTask:
    id: str
    account_id: str
    risk_score: int
    state: RotationState
    created_at: datetime
    updated_at: datetime

    @property
    def is_terminal(self):
        return self.state in TERMINAL_STATES

    @property
    def needs_recovery(self):
        return (
            self.state
            == RotationState.RECOVERY_REQUIRED
        )

    @property
    def can_cancel(self):
        return (
            RotationState.CANCELLED
            in ALLOWED_TRANSITIONS[self.state]
        )


def create_rotation_task(
    account_id: str,
    risk_score: int,
):
    if not isinstance(account_id, str):
        raise ValueError("Invalid account ID.")

    if not account_id.strip():
        raise ValueError("Account ID is required.")

    if not isinstance(risk_score, int):
        raise ValueError("Invalid risk score.")

    if isinstance(risk_score, bool):
        raise ValueError("Invalid risk score.")

    if not 0 <= risk_score <= 100:
        raise ValueError(
            "Risk score must be between 0 and 100."
        )

    timestamp = utc_now()

    return RotationTask(
        id=str(uuid4()),
        account_id=account_id,
        risk_score=risk_score,
        state=RotationState.PENDING,
        created_at=timestamp,
        updated_at=timestamp,
    )


def transition(task, target):
    if not isinstance(target, RotationState):
        raise RotationTransitionError(
            "Invalid rotation state."
        )

    allowed = ALLOWED_TRANSITIONS[task.state]

    if target not in allowed:
        raise RotationTransitionError(
            f"Cannot transition from "
            f"{task.state.value} to "
            f"{target.value}."
        )

    return replace(
        task,
        state=target,
        updated_at=utc_now(),
    )


def cancel_rotation(task):
    if task.state in {
        RotationState.PENDING,
        RotationState.GENERATED,
    }:
        return transition(
            task,
            RotationState.CANCELLED,
        )

    if task.state in {
        RotationState.CHANGED,
        RotationState.VERIFIED,
    }:
        return transition(
            task,
            RotationState.RECOVERY_REQUIRED,
        )

    raise RotationTransitionError(
        "Rotation cannot be cancelled in this state."
    )


def fail_rotation(
    task,
    *,
    website_change_uncertain=False,
):
    if task.state == RotationState.PENDING:
        return transition(
            task,
            RotationState.FAILED,
        )

    if task.state == RotationState.GENERATED:

        target = (
            RotationState.RECOVERY_REQUIRED
            if website_change_uncertain
            else RotationState.FAILED
        )

        return transition(task, target)

    if task.state in {
        RotationState.CHANGED,
        RotationState.VERIFIED,
    }:
        return transition(
            task,
            RotationState.RECOVERY_REQUIRED,
        )

    raise RotationTransitionError(
        "Failure cannot be recorded in this state."
    )
