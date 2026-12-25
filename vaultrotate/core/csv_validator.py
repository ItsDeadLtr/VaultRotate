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

MAX_FILE_SIZE = 10 * 1024 * 1024


@dataclass(frozen=True)
class ValidationReport:
    total: int
    valid: int
    invalid: int
    duplicates: int
    conflicts: int = 0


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
    if path.stat().st_size > MAX_FILE_SIZE:
        raise ValueError("CSV exceeds the file size limit.")

    total = 0
    valid = 0
    invalid = 0
    duplicates = 0
    conflicts = 0

    seen = {}

    with path.open(
        "r",
        encoding="utf-8-sig",
        newline="",
    ) as file:

        reader = csv.DictReader(file, strict=True)

        fields = reader.fieldnames or []

        if len(fields) != len(set(fields)):
            raise ValueError("Duplicate CSV column names.")

        if not REQUIRED_COLUMNS.issubset(fields):
            raise ValueError("Missing required CSV columns.")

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
            password = row["password"]

            if (
                not row["name"].strip()
                or not valid_url(url)
                or not password
            ):
                invalid += 1
                continue

            identity = (url, username)

            if identity in seen:
                if password == seen[identity]:
                    duplicates += 1
                else:
                    conflicts += 1

                continue

            seen[identity] = password
            valid += 1

    return ValidationReport(
        total=total,
        valid=valid,
        invalid=invalid,
        duplicates=duplicates,
        conflicts=conflicts,
    )
