
from vaultrotate.core import (
    protected_rotation,
    rotation_resumption,
    rotation_deferral,
)

from vaultrotate.storage import (
    persistent_rotation_commit,
    execution_claim,
    lifecycle_transaction,
    execution_admission,
)

from pathlib import Path

import pytest

from vaultrotate.core.account_classification import (
    AccountCategory,
    RESTRICTED_CATEGORIES,
)

from vaultrotate.core.models import Credential

from vaultrotate.security.encryption import decrypt

from vaultrotate.storage import rotation_repository
from vaultrotate.storage import execution_account_guard

from vaultrotate.storage.account_policy_guard import (
    AccountPolicyGuardError,
    AccountAutomationDeniedError,
    evaluate_stored_account,
)


LEGACY_SIMULATION_MODULES = frozenset({
    "test_credential_guard.py",
    "test_rotation_state_guard.py",
    "test_rotation_scheduler.py",
    "test_protected_rotation.py",
    "test_recovery_aware_backup.py",
    "test_intervention_repository.py",
    "test_action_required_integration.py",
    "test_recovery_reconciliation.py",
    "test_intervention_guard.py",
    "test_credential_integrity.py",
    "test_persistent_rotation_commit.py",
    "test_action_required_resumption.py",
    "test_persistent_rotation_queue.py",
    "test_rotation_resumption.py",
    "test_batch_rotation.py",
    "test_rotation_deferral.py",
    "test_rotation_repository.py",
    "test_rotation_version.py",
    "test_credential_enforcement.py",
    "test_execution_claim.py",
    "test_execution_guard.py",
    "test_execution_ownership_integration.py",
    "test_rotation_lock_integration.py",
    "test_rotation_session.py",
    "test_batch_claim_integration.py",
})


@pytest.fixture(autouse=True)
def isolate_legacy_rotation_simulations(
    request,
    monkeypatch,
):

    filename = Path(
        request.node.path
    ).name

    if filename not in LEGACY_SIMULATION_MODULES:
        return

    original = (
        rotation_repository.require_stored_account_allowed
    )

    def simulated_admission(
        connection,
        vault_key,
        account_id,
        operation,
    ):

        if not connection.in_transaction:

            raise AccountPolicyGuardError(
                "Active transaction required."
            )

        row = connection.execute(
            """
            SELECT encrypted_data
            FROM credentials
            WHERE id = ?
            """,
            (account_id,),
        ).fetchone()

        if row is not None:

            try:

                plaintext = decrypt(
                    row[0],
                    vault_key,
                    (
                        f"VaultRotate-Credential-v1:{account_id}"
                    ).encode("utf-8"),
                )

                credential = (
                    Credential.model_validate_json(
                        plaintext
                    )
                )

            except Exception:

                return original(
                    connection,
                    vault_key,
                    account_id,
                    operation,
                )

            if (
                credential.id == account_id
                and credential.category
                not in RESTRICTED_CATEGORIES
                and credential.manual_only is False
            ):

                from urllib.parse import urlsplit

                parsed = urlsplit(
                    credential.url
                )

                hostname = parsed.hostname or ""

                if (
                    parsed.scheme == "https"
                    and parsed.username is None
                    and parsed.password is None
                    and (
                        hostname == "example.invalid"
                        or hostname.endswith(
                            ".example.invalid"
                        )
                    )
                ):

                    # Local regression simulation only.
                    # No website interaction is authorized.

                    return None

        return original(
            connection,
            vault_key,
            account_id,
            operation,
        )

    monkeypatch.setattr(
        rotation_repository,
        "require_stored_account_allowed",
        simulated_admission,
    )

    monkeypatch.setattr(
        execution_account_guard,
        "require_stored_account_allowed",
        simulated_admission,
    )

    for module in (
        protected_rotation,
        rotation_resumption,
        rotation_deferral,
        persistent_rotation_commit,
        execution_claim,
        lifecycle_transaction,
        execution_admission,
    ):

        monkeypatch.setattr(
            module,
            "require_stored_account_allowed",
            simulated_admission,
        )

@pytest.fixture(autouse=True)
def isolate_legacy_dashboard_simulations(
    request,
    monkeypatch,
):

    from urllib.parse import urlsplit

    from vaultrotate.core.action_required_service import (
        ActionRequiredService,
    )

    from vaultrotate.security.account_access_policy import (
        AccountAccessDecision,
        AccountOperation,
    )

    filename = Path(request.node.path).name

    if filename not in {
        "test_action_required_integration.py",
        "test_action_required_resumption.py",
    }:

        return

    original = ActionRequiredService._evaluate_account

    def simulated_evaluation(account):

        try:

            parsed = urlsplit(account.url)

            hostname = parsed.hostname or ""

            simulated = (
                parsed.scheme == "https"
                and parsed.username is None
                and parsed.password is None
                and parsed.port in {None, 443}
                and account.category
                not in RESTRICTED_CATEGORIES
                and account.manual_only is False
                and (
                    hostname == "example.invalid"
                    or hostname.endswith(
                        ".example.invalid"
                    )
                )
            )

        except ValueError:

            simulated = False

        if simulated:

            return AccountAccessDecision(
                allowed=True,
                operation=AccountOperation.RESUME_ROTATION,
                category=AccountCategory.GENERAL,
                hostname=hostname,
                origin=f"https://{hostname}",
                reason=None,
            )

        return original(account)

    monkeypatch.setattr(
        ActionRequiredService,
        "_evaluate_account",
        staticmethod(simulated_evaluation),
    )
