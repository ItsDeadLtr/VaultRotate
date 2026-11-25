import csv

from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit


REQUIRED_COLUMNS = {
    "name",
    "url",
    "username",
    "password",
}


@dataclass(frozen=True)
class ValidationReport:
    total: int
    valid: int
    invalid: int
    duplicates: int


def valid_url(url: str) -> bool:
    try:
        parsed = urlsplit(url)

        return (
            parsed.scheme in {"https", "http"}
            and bool(parsed.hostname)
            and parsed.username is None
            and parsed.password is None
        )

    except ValueError:
        return False


def validate_csv(path: Path) -> ValidationReport:
    total = 0
    valid = 0
    invalid = 0
    duplicates = 0

    seen = set()

    with path.open(
        "r",
        encoding="utf-8-sig",
        newline="",
    ) as file:

        reader = csv.DictReader(file)

        headers = set(reader.fieldnames or [])

        if not REQUIRED_COLUMNS.issubset(headers):
            raise ValueError(
                "Missing required CSV columns."
            )

        for row in reader:
            total += 1

            if None in row or any(
                row.get(column) is None
                for column in REQUIRED_COLUMNS
            ):
                invalid += 1
                continue

            url = row["url"].strip()
            username = row["username"]

            if not valid_url(url) or not row["password"]:
                invalid += 1
                continue

            identity = (url, username)

            if identity in seen:
                duplicates += 1
                continue

            seen.add(identity)
            valid += 1

    return ValidationReport(
        total=total,
        valid=valid,
        invalid=invalid,
        duplicates=duplicates,
    )
