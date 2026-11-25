import csv

from dataclasses import dataclass, field
from pathlib import Path

from vaultrotate.core.models import Credential
from vaultrotate.core.csv_validator import (
    REQUIRED_COLUMNS,
    MAX_FILE_SIZE,
    valid_url,
)


@dataclass(frozen=True)
class ParsedRow:
    row_number: int
    credential: Credential | None = field(
        repr=False
    )
    error: str | None = None


def parse_csv(path: Path) -> tuple[ParsedRow, ...]:
    path = Path(path)

    if path.stat().st_size > MAX_FILE_SIZE:
        raise ValueError("CSV exceeds file size limit.")

    records = []

    with path.open(
        "r",
        encoding="utf-8-sig",
        newline="",
    ) as file:

        reader = csv.DictReader(file, strict=True)

        fields = reader.fieldnames or []

        if len(fields) != len(set(fields)):
            raise ValueError("Duplicate CSV headers.")

        if not REQUIRED_COLUMNS.issubset(fields):
            raise ValueError("Missing required columns.")

        for number, row in enumerate(reader, start=2):

            if None in row or any(
                row.get(column) is None
                for column in REQUIRED_COLUMNS
            ):
                records.append(
                    ParsedRow(number, None, "Malformed row")
                )
                continue

            name = row["name"].strip()
            url = row["url"].strip()
            username = row["username"]
            password = row["password"]
            notes = row.get("note") or ""

            if not name:
                records.append(
                    ParsedRow(number, None, "Missing name")
                )
                continue

            if not valid_url(url):
                records.append(
                    ParsedRow(number, None, "Invalid URL")
                )
                continue

            if not password:
                records.append(
                    ParsedRow(number, None, "Missing password")
                )
                continue

            try:
                credential = Credential(
                    name=name,
                    url=url,
                    username=username,
                    password=password,
                    notes=notes,
                )

            except ValueError:
                records.append(
                    ParsedRow(
                        number,
                        None,
                        "Invalid credential",
                    )
                )
                continue

            records.append(
                ParsedRow(number, credential)
            )

    return tuple(records)
