import hashlib
import hmac
import secrets

from collections import defaultdict
from dataclasses import dataclass


@dataclass(frozen=True)
class ReusedAccount:
    id: str
    name: str
    url: str
    username: str


@dataclass(frozen=True)
class ReuseGroup:
    accounts: tuple[ReusedAccount, ...]

    @property
    def count(self):
        return len(self.accounts)


@dataclass(frozen=True)
class ReuseReport:
    total_accounts: int
    unique_passwords: int
    groups: tuple[ReuseGroup, ...]

    @property
    def reused_accounts(self):
        return sum(group.count for group in self.groups)

    @property
    def reused_passwords(self):
        return len(self.groups)

    @property
    def non_reused_accounts(self):
        return self.total_accounts - self.reused_accounts


def analyze_password_reuse(credentials) -> ReuseReport:
    """Group equal passwords with ephemeral, per-scan keyed fingerprints."""
    # A fresh secret key prevents linking fingerprints across scans. No
    # password verifier or fingerprint is persisted, logged, or returned.
    key = secrets.token_bytes(32)

    grouped = defaultdict(list)
    seen_ids = set()

    for credential in credentials:

        account_id = str(credential.id)

        if account_id in seen_ids:
            raise ValueError("Duplicate credential identifier.")

        seen_ids.add(account_id)

        password = credential.password.get_secret_value()

        fingerprint = hmac.new(
            key,
            password.encode("utf-8"),
            hashlib.sha256,
        ).digest()

        grouped[fingerprint].append(
            ReusedAccount(
                id=account_id,
                name=credential.name,
                url=credential.url,
                username=credential.username,
            )
        )

        del password

    groups = [
        ReuseGroup(
            accounts=tuple(
                sorted(
                    accounts,
                    key=lambda account: (
                        account.name.casefold(),
                        account.id,
                    ),
                )
            )
        )
        for accounts in grouped.values()
        if len(accounts) > 1
    ]

    groups.sort(
        key=lambda group: (
            -group.count,
            group.accounts[0].name.casefold(),
            group.accounts[0].id,
        )
    )

    report = ReuseReport(
        total_accounts=len(seen_ids),
        unique_passwords=len(grouped),
        groups=tuple(groups),
    )

    grouped.clear()
    del key

    return report
