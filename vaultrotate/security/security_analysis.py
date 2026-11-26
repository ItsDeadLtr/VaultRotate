from dataclasses import dataclass
from datetime import datetime, timezone

from vaultrotate.security.password_strength import (
    analyze_password,
    StrengthReport,
)

from vaultrotate.security.password_reuse import (
    analyze_password_reuse,
)

from vaultrotate.security.password_breach import (
    check_password,
    BreachReport,
    BreachStatus,
)

from vaultrotate.storage.inventory import list_accounts
from vaultrotate.storage.credentials import CredentialStore


@dataclass(frozen=True)
class AccountSecurityReport:
    id: str
    name: str
    url: str
    username: str
    strength: StrengthReport
    reused: bool
    breach: BreachReport | None

    @property
    def compromised(self):
        return (
            self.breach is not None
            and self.breach.status == BreachStatus.COMPROMISED
        )

    @property
    def weak(self):
        return (
            not self.strength.analysis_limited
            and self.strength.needs_rotation
        )

    @property
    def needs_rotation(self):
        return (
            self.compromised
            or self.reused
            or self.weak
        )


@dataclass(frozen=True)
class SecurityReport:
    accounts: tuple[AccountSecurityReport, ...]
    scanned_at: datetime
    breach_scan_enabled: bool
    reuse_groups: int

    @property
    def total_accounts(self):
        return len(self.accounts)

    @property
    def weak_accounts(self):
        return sum(
            account.weak
            for account in self.accounts
        )

    @property
    def reused_accounts(self):
        return sum(
            account.reused
            for account in self.accounts
        )

    @property
    def compromised_accounts(self):
        return sum(
            account.compromised
            for account in self.accounts
        )

    @property
    def rotation_required(self):
        return sum(
            account.needs_rotation
            for account in self.accounts
        )

    @property
    def breach_checked(self):
        return sum(
            account.breach is not None
            and account.breach.status != BreachStatus.UNKNOWN
            for account in self.accounts
        )

    @property
    def breach_unknown(self):
        return self.total_accounts - self.breach_checked

    @property
    def strength_unknown(self):
        return sum(
            account.strength.analysis_limited
            for account in self.accounts
        )

    @property
    def healthy_accounts(self):
        return sum(
            not account.needs_rotation
            and not account.strength.analysis_limited
            and account.breach is not None
            and account.breach.status == BreachStatus.NOT_FOUND
            for account in self.accounts
        )


def analyze_credentials(
    credentials,
    *,
    include_breach=False,
    fetcher=None,
):
    credentials = tuple(credentials)

    reuse = analyze_password_reuse(credentials)

    reused_ids = {
        account.id
        for group in reuse.groups
        for account in group.accounts
    }

    reports = []

    for credential in credentials:

        password = credential.password.get_secret_value()

        strength = analyze_password(
            password,
            user_inputs=[
                credential.name,
                credential.username,
            ],
        )

        breach = None

        if include_breach:
            breach = check_password(
                password,
                fetcher=fetcher,
            )

        reports.append(
            AccountSecurityReport(
                id=str(credential.id),
                name=credential.name,
                url=credential.url,
                username=credential.username,
                strength=strength,
                reused=str(credential.id) in reused_ids,
                breach=breach,
            )
        )

        del password

    return SecurityReport(
        accounts=tuple(reports),
        scanned_at=datetime.now(timezone.utc),
        breach_scan_enabled=include_breach,
        reuse_groups=reuse.reused_passwords,
    )


def analyze_vault(
    vault,
    *,
    include_breach=False,
    fetcher=None,
):
    if not vault.is_unlocked:
        raise PermissionError("The vault is locked.")

    store = CredentialStore(vault)
    credentials = []

    try:
        for account in list_accounts(vault):

            if not vault.is_unlocked:
                raise PermissionError("The vault is locked.")

            credential = store.get(account.id)

            if credential is None:
                raise RuntimeError(
                    "Credential unavailable."
                )

            credentials.append(credential)

        report = analyze_credentials(
            credentials,
            include_breach=include_breach,
            fetcher=fetcher,
        )

        if not vault.is_unlocked:
            raise PermissionError("The vault is locked.")

        return report

    finally:
        credentials.clear()
