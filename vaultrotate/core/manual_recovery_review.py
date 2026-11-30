from dataclasses import dataclass

from vaultrotate.core.rotation import RotationState


@dataclass(frozen=True)
class ManualRecoveryReview:

    task_id: str

    account_id: str

    state: RotationState

    credential_fingerprint: str

    recovery_fingerprint: str

    database_fingerprint: str

    session_epoch: int

    issued_at_ns: int = 0

    expires_at_ns: int = 0

    authentication_tag: str = ""
