import ipaddress
import re

from dataclasses import dataclass
from urllib.parse import urlsplit


class SecureURLError(ValueError):
    pass


DOMAIN_LABEL = re.compile(
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
)


@dataclass(frozen=True)
class NormalizedOrigin:

    scheme: str

    hostname: str

    port: int

    @property
    def origin(self):

        if self.port == 443:

            return f"https://{self.hostname}"

        return (
            f"https://{self.hostname}:{self.port}"
        )


def normalize_hostname(hostname):

    if (
        not isinstance(hostname, str)
        or not hostname
        or len(hostname) > 1024
    ):

        raise SecureURLError(
            "Invalid hostname."
        )

    if any(
        character.isspace()
        or ord(character) < 32
        or ord(character) == 127
        for character in hostname
    ):

        raise SecureURLError(
            "Invalid hostname characters."
        )

    if any(
        character in hostname
        for character in (
            "/",
            "\\",
            "@",
            "%",
            "?",
            "#",
            ":",
            "[",
            "]",
        )
    ):

        raise SecureURLError(
            "Unsafe hostname."
        )

    # Restrict automation candidates to ASCII
    # hostnames for the initial implementation.
    #
    # Internationalized domains require dedicated
    # browser-compatible IDNA validation later.

    if not hostname.isascii():

        raise SecureURLError(
            "Internationalized hostname requires manual review."
        )

    hostname = hostname.lower()

    if hostname.endswith("."):

        hostname = hostname[:-1]

    if (
        not hostname
        or len(hostname) > 253
    ):

        raise SecureURLError(
            "Invalid hostname length."
        )

    try:

        ipaddress.ip_address(hostname)

    except ValueError:

        pass

    else:

        raise SecureURLError(
            "IP address automation is prohibited."
        )

    labels = hostname.split(".")

    if len(labels) < 2:

        raise SecureURLError(
            "Fully qualified hostname required."
        )

    for label in labels:

        if DOMAIN_LABEL.fullmatch(label) is None:

            raise SecureURLError(
                "Invalid domain label."
            )

        if label.startswith("xn--"):

            raise SecureURLError(
                "Internationalized hostname requires manual review."
            )

    # Reject numeric and alternative IP-like
    # hostname representations.

    final_label = labels[-1]

    if (
        final_label.isdigit()
        or re.fullmatch(
            r"0x[0-9a-f]+",
            final_label,
        )
    ):

        raise SecureURLError(
            "Numeric hostname is prohibited."
        )

    if final_label in {
        "localhost",
        "local",
        "internal",
        "lan",
        "home",
        "onion",
        "invalid",
        "test",
    }:

        raise SecureURLError(
            "Unsupported hostname namespace."
        )

    return hostname


def normalize_origin(url):

    if (
        not isinstance(url, str)
        or not url
        or len(url) > 8192
    ):

        raise SecureURLError(
            "Invalid website URL."
        )

    if any(
        character.isspace()
        or ord(character) < 32
        or ord(character) == 127
        for character in url
    ):

        raise SecureURLError(
            "Invalid URL characters."
        )

    if "\\" in url:

        raise SecureURLError(
            "Ambiguous URL separators."
        )

    try:

        parsed = urlsplit(url)

        if parsed.scheme.lower() != "https":

            raise SecureURLError(
                "HTTPS is required."
            )

        if not parsed.netloc:

            raise SecureURLError(
                "Missing website hostname."
            )

        if (
            parsed.username is not None
            or parsed.password is not None
            or "@" in parsed.netloc
        ):

            raise SecureURLError(
                "URL credentials are prohibited."
            )

        if not parsed.hostname:

            raise SecureURLError(
                "Missing website hostname."
            )

        if (
            parsed.netloc.endswith(":")
            or not parsed.netloc.isascii()
        ):

            raise SecureURLError(
                "Invalid website authority."
            )

        hostname = normalize_hostname(
            parsed.hostname
        )

        port = parsed.port

        if port is None:

            port = 443

        if port != 443:

            raise SecureURLError(
                "Nonstandard HTTPS ports are prohibited."
            )

    except SecureURLError:

        raise

    except (ValueError, UnicodeError):

        raise SecureURLError(
            "Invalid website URL."
        ) from None

    return NormalizedOrigin(
        scheme="https",
        hostname=hostname,
        port=port,
    )


def domain_matches(hostname, domain):

    hostname = normalize_hostname(hostname)

    domain = normalize_hostname(domain)

    return (
        hostname == domain
        or hostname.endswith("." + domain)
    )
