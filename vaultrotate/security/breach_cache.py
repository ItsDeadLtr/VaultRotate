import re

from collections import OrderedDict

from vaultrotate.security.password_breach import (
    fetch_range,
    parse_range,
    MAX_RESPONSE_SIZE,
)


class BreachCache:

    def __init__(
        self,
        fetcher=None,
        max_entries=128,
    ):
        if max_entries < 1:
            raise ValueError(
                "Cache size must be positive."
            )

        self._fetcher = (
            fetcher if fetcher is not None
            else fetch_range
        )

        self._max_entries = max_entries
        self._cache = OrderedDict()

        self._hits = 0
        self._misses = 0

    @property
    def hits(self):
        return self._hits

    @property
    def misses(self):
        return self._misses

    @property
    def size(self):
        return len(self._cache)

    def fetch(self, prefix):

        if not re.fullmatch(r"[A-F0-9]{5}", prefix):
            raise ValueError("Invalid hash prefix.")

        if prefix in self._cache:
            self._hits += 1

            self._cache.move_to_end(prefix)

            return self._cache[prefix]

        self._misses += 1

        response = self._fetcher(prefix)

        if not isinstance(response, str):
            raise ValueError("Invalid response type.")

        if len(response) > MAX_RESPONSE_SIZE:
            raise ValueError("Response exceeds size limit.")

        # Validate the complete response before caching.
        parse_range(response, "0" * 35)

        self._cache[prefix] = response

        if len(self._cache) > self._max_entries:
            self._cache.popitem(last=False)

        return response

    def clear(self):
        self._cache.clear()

        self._hits = 0
        self._misses = 0

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.clear()
        return False
