import pytest

from vaultrotate.security.breach_cache import BreachCache
from vaultrotate.security.password_breach import (
    check_password,
    password_hash_parts,
    BreachStatus,
)


RESPONSE = "A" * 35 + ":100"


def test_cache_miss():
    cache = BreachCache(
        fetcher=lambda prefix: RESPONSE
    )

    assert cache.fetch("ABCDE") == RESPONSE
    assert cache.misses == 1
    assert cache.hits == 0
    assert cache.size == 1


def test_cache_hit():
    requests = []

    def fetch(prefix):
        requests.append(prefix)
        return RESPONSE

    cache = BreachCache(fetcher=fetch)

    cache.fetch("ABCDE")
    cache.fetch("ABCDE")

    assert requests == ["ABCDE"]
    assert cache.hits == 1
    assert cache.misses == 1


def test_distinct_prefixes():
    cache = BreachCache(
        fetcher=lambda prefix: RESPONSE
    )

    cache.fetch("ABCDE")
    cache.fetch("12345")

    assert cache.size == 2
    assert cache.misses == 2


def test_cache_capacity():
    cache = BreachCache(
        fetcher=lambda prefix: RESPONSE,
        max_entries=2,
    )

    cache.fetch("AAAAA")
    cache.fetch("BBBBB")
    cache.fetch("CCCCC")

    assert cache.size == 2


def test_least_recently_used_eviction():
    requests = []

    def fetch(prefix):
        requests.append(prefix)
        return RESPONSE

    cache = BreachCache(
        fetcher=fetch,
        max_entries=2,
    )

    cache.fetch("AAAAA")
    cache.fetch("BBBBB")
    cache.fetch("AAAAA")
    cache.fetch("CCCCC")
    cache.fetch("BBBBB")

    assert requests == [
        "AAAAA",
        "BBBBB",
        "CCCCC",
        "BBBBB",
    ]


def test_cache_clear():
    cache = BreachCache(
        fetcher=lambda prefix: RESPONSE
    )

    cache.fetch("ABCDE")
    cache.fetch("ABCDE")

    cache.clear()

    assert cache.size == 0
    assert cache.hits == 0
    assert cache.misses == 0


def test_context_manager_cleanup():
    with BreachCache(
        fetcher=lambda prefix: RESPONSE
    ) as cache:

        cache.fetch("ABCDE")
        assert cache.size == 1

    assert cache.size == 0


def test_failed_request_not_cached():
    def unavailable(prefix):
        raise TimeoutError()

    cache = BreachCache(fetcher=unavailable)

    with pytest.raises(TimeoutError):
        cache.fetch("ABCDE")

    assert cache.size == 0


def test_invalid_prefix_rejected():
    cache = BreachCache(
        fetcher=lambda prefix: RESPONSE
    )

    with pytest.raises(ValueError):
        cache.fetch("INVALID")

    assert cache.size == 0


def test_invalid_capacity():
    with pytest.raises(ValueError):
        BreachCache(max_entries=0)


def test_reused_password_single_request():
    password = "DummySharedPassword2026!"

    prefix, suffix = password_hash_parts(password)

    requests = []

    def fetch(value):
        requests.append(value)
        return f"{suffix}:42"

    with BreachCache(fetcher=fetch) as cache:

        first = check_password(
            password,
            fetcher=cache.fetch,
        )

        second = check_password(
            password,
            fetcher=cache.fetch,
        )

        assert first.status == BreachStatus.COMPROMISED
        assert second.status == BreachStatus.COMPROMISED

        assert requests == [prefix]
        assert cache.hits == 1


def test_malformed_response_not_cached():
    cache = BreachCache(
        fetcher=lambda prefix: "Invalid response"
    )

    with pytest.raises(ValueError):
        cache.fetch("ABCDE")

    assert cache.size == 0


def test_cleanup_after_exception():
    cache = BreachCache(
        fetcher=lambda prefix: RESPONSE
    )

    with pytest.raises(RuntimeError):
        with cache:
            cache.fetch("ABCDE")
            raise RuntimeError("Test failure")

    assert cache.size == 0
