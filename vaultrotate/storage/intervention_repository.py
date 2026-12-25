import json

from dataclasses import asdict
from datetime import datetime

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from vaultrotate.security.encryption import (
    encrypt,
    decrypt,
)

from vaultrotate.core.authentication_challenge import (
    AuthenticationIntervention,
    ChallengeType,
    ChallengeCategory,
    ChallengeStage,
    ChallengeDisposition,
    RotationMode,
    InterventionStatus,
    classify_challenge,
    determine_disposition,
    validate_identifier,
)

from vaultrotate.core.rotation import (
    TERMINAL_STATES,
)


class InterventionRepositoryError(RuntimeError):
    pass


KEY_CONTEXT = (
    b"VaultRotate:authentication-intervention-key:v1"
)


def derive_intervention_key(vault_key):

    if (
        not isinstance(vault_key, bytes)
        or len(vault_key) != 32
    ):
        raise InterventionRepositoryError(
            "Invalid vault encryption key."
        )

    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=KEY_CONTEXT,
    ).derive(vault_key)


def build_aad(intervention_id, task_id, account_id):

    return json.dumps(
        [
            "VaultRotate:authentication-intervention:v1",
            intervention_id,
            task_id,
            account_id,
        ],
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def validate_intervention(intervention):

    if not isinstance(
        intervention,
        AuthenticationIntervention,
    ):
        raise InterventionRepositoryError(
            "Invalid intervention record."
        )

    validate_identifier(intervention.id)
    validate_identifier(intervention.task_id)
    validate_identifier(intervention.account_id)

    enum_fields = (
        (intervention.challenge_type, ChallengeType),
        (intervention.category, ChallengeCategory),
        (intervention.stage, ChallengeStage),
        (intervention.mode, RotationMode),
        (intervention.disposition, ChallengeDisposition),
        (intervention.status, InterventionStatus),
    )

    for value, expected_type in enum_fields:

        if not isinstance(value, expected_type):
            raise InterventionRepositoryError(
                "Invalid intervention metadata."
            )

    if intervention.category != classify_challenge(
        intervention.challenge_type
    ):
        raise InterventionRepositoryError(
            "Challenge category mismatch."
        )

    expected = determine_disposition(
        intervention.challenge_type,
        intervention.stage,
        intervention.mode,
        website_change_uncertain=(
            intervention.requires_recovery
        ),
    )

    if intervention.disposition != expected:
        raise InterventionRepositoryError(
            "Invalid intervention disposition."
        )

    if (
        not isinstance(
            intervention.created_at, datetime
        )
        or not isinstance(
            intervention.updated_at, datetime
        )
        or intervention.created_at.utcoffset() is None
        or intervention.updated_at.utcoffset() is None
        or intervention.updated_at
        < intervention.created_at
    ):
        raise InterventionRepositoryError(
            "Invalid intervention timestamps."
        )

    return intervention


def encrypt_intervention(vault_key, intervention):

    validate_intervention(intervention)

    key = derive_intervention_key(vault_key)

    data = asdict(intervention)

    data["created_at"] = (
        intervention.created_at.isoformat()
    )

    data["updated_at"] = (
        intervention.updated_at.isoformat()
    )

    plaintext = json.dumps(
        data,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")

    aad = build_aad(
        intervention.id,
        intervention.task_id,
        intervention.account_id,
    )

    return encrypt(
        plaintext,
        key,
        aad,
    )


def decrypt_intervention(
    vault_key,
    intervention_id,
    task_id,
    account_id,
    encrypted_data,
):

    try:

        key = derive_intervention_key(vault_key)

        aad = build_aad(
            intervention_id,
            task_id,
            account_id,
        )

        plaintext = decrypt(
            encrypted_data,
            key,
            aad,
        )

        data = json.loads(plaintext)

        intervention = AuthenticationIntervention(
            id=data["id"],
            task_id=data["task_id"],
            account_id=data["account_id"],
            challenge_type=ChallengeType(
                data["challenge_type"]
            ),
            category=ChallengeCategory(
                data["category"]
            ),
            stage=ChallengeStage(
                data["stage"]
            ),
            mode=RotationMode(
                data["mode"]
            ),
            disposition=ChallengeDisposition(
                data["disposition"]
            ),
            status=InterventionStatus(
                data["status"]
            ),
            created_at=datetime.fromisoformat(
                data["created_at"]
            ),
            updated_at=datetime.fromisoformat(
                data["updated_at"]
            ),
        )

        if (
            intervention.id != intervention_id
            or intervention.task_id != task_id
            or intervention.account_id != account_id
        ):
            raise InterventionRepositoryError(
                "Intervention identity mismatch."
            )

        return validate_intervention(
            intervention
        )

    except Exception:

        raise InterventionRepositoryError(
            "Intervention authentication failed."
        ) from None


class InterventionRepository:

    def __init__(self, journal, repository):

        if repository._journal is not journal:
            raise InterventionRepositoryError(
                "Vault session mismatch."
            )

        self._journal = journal
        self._repository = repository

    def initialize(self):

        with self._journal._connection() as connection:

            connection.execute("BEGIN IMMEDIATE")

            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS
                    authentication_interventions (
                        id TEXT PRIMARY KEY NOT NULL,
                        task_id TEXT NOT NULL,
                        account_id TEXT NOT NULL,
                        encrypted_data BLOB NOT NULL
                    )
                """
            )

            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS
                    intervention_task_index
                ON authentication_interventions(task_id)
                """
            )

            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS
                    intervention_account_index
                ON authentication_interventions(account_id)
                """
            )

    def _deserialize(self, row):

        return decrypt_intervention(
            self._journal._require_key(),
            row[0],
            row[1],
            row[2],
            row[3],
        )

    def add(self, intervention):

        validate_intervention(intervention)

        if (
            intervention.status
            != InterventionStatus.PENDING
        ):
            raise InterventionRepositoryError(
                "New interventions must be pending."
            )

        with self._journal._connection() as connection:

            connection.execute("BEGIN IMMEDIATE")

            task_row = connection.execute(
                """
                SELECT id, account_id, risk_score,
                       state, created_at, updated_at
                FROM rotation_tasks
                WHERE id = ?
                """,
                (intervention.task_id,),
            ).fetchone()

            if task_row is None:
                raise InterventionRepositoryError(
                    "Rotation task not found."
                )

            task = self._repository._deserialize(
                task_row
            )

            if task.account_id != intervention.account_id:
                raise InterventionRepositoryError(
                    "Rotation account identity mismatch."
                )

            if task.state in TERMINAL_STATES:
                raise InterventionRepositoryError(
                    "Rotation task is already terminal."
                )

            existing = connection.execute(
                """
                SELECT id, task_id, account_id,
                       encrypted_data
                FROM authentication_interventions
                WHERE task_id = ?
                   OR account_id = ?
                   OR id = ?
                """,
                (
                    intervention.task_id,
                    intervention.account_id,
                    intervention.id,
                ),
            ).fetchall()

            for row in existing:

                previous = self._deserialize(row)

                if previous.id == intervention.id:
                    raise InterventionRepositoryError(
                        "Intervention already exists."
                    )

                if previous.is_pending:
                    raise InterventionRepositoryError(
                        "Unresolved intervention exists."
                    )

            encrypted_data = encrypt_intervention(
                self._journal._require_key(),
                intervention,
            )

            connection.execute(
                """
                INSERT INTO authentication_interventions (
                    id,
                    task_id,
                    account_id,
                    encrypted_data
                )
                VALUES (?, ?, ?, ?)
                """,
                (
                    intervention.id,
                    intervention.task_id,
                    intervention.account_id,
                    encrypted_data,
                ),
            )

        return intervention

    def get(self, intervention_id):

        with self._journal._connection() as connection:

            row = connection.execute(
                """
                SELECT id, task_id, account_id,
                       encrypted_data
                FROM authentication_interventions
                WHERE id = ?
                """,
                (intervention_id,),
            ).fetchone()

            if row is None:
                return None

            return self._deserialize(row)

    def list_interventions(self):

        with self._journal._connection() as connection:

            connection.execute("BEGIN")

            rows = connection.execute(
                """
                SELECT id, task_id, account_id,
                       encrypted_data
                FROM authentication_interventions
                """
            ).fetchall()

            interventions = [
                self._deserialize(row)
                for row in rows
            ]

        return tuple(
            sorted(
                interventions,
                key=lambda item: (
                    item.created_at,
                    item.id,
                ),
            )
        )

    def pending_interventions(self):

        return tuple(
            item
            for item in self.list_interventions()
            if item.is_pending
        )

    def two_factor_interventions(self):

        return tuple(
            item
            for item in self.pending_interventions()
            if item.is_two_factor
        )

    def for_account(self, account_id):

        return tuple(
            item
            for item in self.list_interventions()
            if item.account_id == account_id
        )

    def for_task(self, task_id):

        return tuple(
            item
            for item in self.list_interventions()
            if item.task_id == task_id
        )

    def count(self):

        return len(
            self.list_interventions()
        )

    def pending_count(self):

        return len(
            self.pending_interventions()
        )

    def two_factor_count(self):

        return len(
            self.two_factor_interventions()
        )
