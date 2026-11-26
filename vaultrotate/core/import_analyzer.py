from collections import defaultdict

from vaultrotate.core.import_plan import (
    ImportPlan,
    PlannedAccount,
)

from vaultrotate.core.import_policy import ImportDecision


def account_identity(credential):
    return (
        credential.url.strip(),
        credential.username,
    )


def analyze_import(parsed_rows, existing_credentials):
    existing = defaultdict(list)
    incoming = defaultdict(list)
    planned = []

    for credential in existing_credentials:
        identity = account_identity(credential)
        existing[identity].append(credential)

    for row in parsed_rows:
        if row.credential is not None:
            identity = account_identity(row.credential)
            incoming[identity].append(row.credential)

    accepted = set()

    for row in parsed_rows:
        credential = row.credential

        if credential is None:
            planned.append(
                PlannedAccount(
                    row_number=row.row_number,
                    name="Invalid record",
                    decision=ImportDecision.INVALID,
                )
            )
            continue

        identity = account_identity(credential)

        passwords = {
            item.password.get_secret_value()
            for item in incoming[identity]
        }

        passwords.update(
            item.password.get_secret_value()
            for item in existing[identity]
        )

        if len(passwords) > 1:
            decision = ImportDecision.CONFLICT

        elif existing[identity]:
            decision = ImportDecision.DUPLICATE

        elif identity in accepted:
            decision = ImportDecision.DUPLICATE

        else:
            decision = ImportDecision.NEW
            accepted.add(identity)

        planned.append(
            PlannedAccount(
                row_number=row.row_number,
                name=credential.name,
                decision=decision,
            )
        )

    return ImportPlan(tuple(planned))
