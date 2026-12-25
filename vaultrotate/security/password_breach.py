import hashlib
import re

from dataclasses import dataclass
from enum import Enum
from urllib.request import (
    Request,
    build_opener,
    HTTPRedirectHandler,
)


API_URL = "https://api.pwnedpasswords.com/range/"
MAX_RESPONSE_SIZE = 1024 * 1024


class BreachStatus(str, Enum):
    COMPROMISED = "Compromised"
    NOT_FOUND = "Not Found"
    UNKNOWN = "Unknown"


@dataclass(frozen=True)
class BreachReport:
    status: BreachStatus
    occurrences: int | None

    @property
    def needs_rotation(self):
        return self.status == BreachStatus.COMPROMISED


class NoRedirectHandler(HTTPRedirectHandler):

    def redirect_request(
        self, req, fp, code, msg, headers, newurl
    ):
        return None


def password_hash_parts(password: str):
    """Produce the SHA-1 range-query parts required by Pwned Passwords."""
    if not isinstance(password, str):
        raise TypeError("Password must be a string.")

    # Protocol-specific lookup only, not a vault KDF or password verifier.
    # Only the five-character prefix may leave the device; no full hash is persisted.
    digest = hashlib.sha1(
        password.encode("utf-8")
    ).hexdigest().upper()

    return digest[:5], digest[5:]


def fetch_range(prefix: str) -> str:
    if not re.fullmatch(r"[A-F0-9]{5}", prefix):
        raise ValueError("Invalid hash prefix.")

    request = Request(
        API_URL + prefix,
        headers={
            "User-Agent": "VaultRotate/0.1.0",
            "Add-Padding": "true",
            "Accept": "text/plain",
        },
        method="GET",
    )

    opener = build_opener(NoRedirectHandler())

    with opener.open(request, timeout=10) as response:

        if response.status != 200:
            raise RuntimeError("Unexpected API response.")

        payload = response.read(
            MAX_RESPONSE_SIZE + 1
        )

        if len(payload) > MAX_RESPONSE_SIZE:
            raise ValueError("API response too large.")

    return payload.decode("ascii")


def parse_range(response: str, suffix: str) -> int:
    if not re.fullmatch(r"[A-F0-9]{35}", suffix):
        raise ValueError("Invalid hash suffix.")

    lines = response.splitlines()

    if not lines:
        raise ValueError("Empty API response.")

    seen = set()
    occurrences = 0

    for line in lines:
        match = re.fullmatch(
            r"([A-Fa-f0-9]{35}):([0-9]+)",
            line,
        )

        if match is None:
            raise ValueError("Malformed API response.")

        candidate = match.group(1).upper()
        count = int(match.group(2))

        if candidate in seen:
            raise ValueError("Duplicate response entry.")

        seen.add(candidate)

        if candidate == suffix:
            occurrences = count

    return occurrences


def check_password(
    password: str,
    *,
    fetcher=None,
) -> BreachReport:

    prefix, suffix = password_hash_parts(password)

    if fetcher is None:
        fetcher = fetch_range

    try:
        response = fetcher(prefix)

        occurrences = parse_range(
            response,
            suffix,
        )

    except Exception:
        return BreachReport(
            status=BreachStatus.UNKNOWN,
            occurrences=None,
        )

    if occurrences > 0:
        return BreachReport(
            status=BreachStatus.COMPROMISED,
            occurrences=occurrences,
        )

    return BreachReport(
        status=BreachStatus.NOT_FOUND,
        occurrences=0,
    )
