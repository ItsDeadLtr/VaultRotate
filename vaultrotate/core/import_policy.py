from enum import Enum


class ImportDecision(str, Enum):
    NEW = "new"
    DUPLICATE = "duplicate"
    CONFLICT = "conflict"
    INVALID = "invalid"


def classify_record(
    *,
    valid: bool,
    exists: bool,
    same_password: bool = False,
) -> ImportDecision:

    if not valid:
        return ImportDecision.INVALID

    if not exists:
        return ImportDecision.NEW

    if same_password:
        return ImportDecision.DUPLICATE

    return ImportDecision.CONFLICT


def requires_review(decision: ImportDecision) -> bool:
    return decision in {
        ImportDecision.CONFLICT,
        ImportDecision.INVALID,
    }
