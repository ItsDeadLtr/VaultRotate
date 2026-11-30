import hashlib
import hmac
import json
import re
import secrets
import time

from dataclasses import asdict, is_dataclass, replace


REVIEW_TTL_SECONDS = 600

REVIEW_TTL_NS = (
    REVIEW_TTL_SECONDS * 1_000_000_000
)

TOKEN_CONTEXT = (
    b"VaultRotate:claim-review-token:v1\x00"
)


class ClaimReviewTokenError(RuntimeError):
    pass


class ClaimReviewAuthenticator:

    def __init__(self):

        # This key is never persisted or exported.
        #
        # Recreating the authenticator invalidates
        # all previously issued review tokens.

        self._key = secrets.token_bytes(32)

    @staticmethod
    def _payload(review):

        if (
            not is_dataclass(review)
            or isinstance(review, type)
        ):

            raise ClaimReviewTokenError(
                "Invalid claim review."
            )

        payload = asdict(review)

        if "authentication_tag" not in payload:

            raise ClaimReviewTokenError(
                "Missing review authentication field."
            )

        payload.pop("authentication_tag")

        return (
            TOKEN_CONTEXT
            + json.dumps(
                payload,
                sort_keys=True,
                ensure_ascii=True,
                separators=(",", ":"),
                allow_nan=False,
            ).encode("utf-8")
        )

    def _authenticate(self, review):

        return hmac.new(
            self._key,
            self._payload(review),
            hashlib.sha256,
        ).hexdigest()

    def issue(self, review):

        if review.authentication_tag != "":

            raise ClaimReviewTokenError(
                "Review has already been authenticated."
            )

        issued_at = time.monotonic_ns()

        prepared = replace(
            review,
            issued_at_ns=issued_at,
            expires_at_ns=(
                issued_at + REVIEW_TTL_NS
            ),
        )

        return replace(
            prepared,
            authentication_tag=(
                self._authenticate(prepared)
            ),
        )

    def verify(self, review):

        try:

            tag = review.authentication_tag

            if (
                not isinstance(tag, str)
                or re.fullmatch(
                    r"[0-9a-f]{64}",
                    tag,
                ) is None
            ):

                raise ClaimReviewTokenError(
                    "Invalid review authentication tag."
                )

            expected = self._authenticate(
                review
            )

            if not hmac.compare_digest(
                expected,
                tag,
            ):

                raise ClaimReviewTokenError(
                    "Review authentication failed."
                )

            if (
                type(review.issued_at_ns) is not int
                or type(review.expires_at_ns) is not int
                or review.issued_at_ns < 0
                or (
                    review.expires_at_ns
                    - review.issued_at_ns
                ) != REVIEW_TTL_NS
            ):

                raise ClaimReviewTokenError(
                    "Invalid review expiration metadata."
                )

            now = time.monotonic_ns()

            if now < review.issued_at_ns:

                raise ClaimReviewTokenError(
                    "Invalid review creation time."
                )

            if now >= review.expires_at_ns:

                raise ClaimReviewTokenError(
                    "Claim review has expired."
                )

        except ClaimReviewTokenError:

            raise

        except Exception:

            raise ClaimReviewTokenError(
                "Claim review could not be authenticated."
            ) from None

        return True
