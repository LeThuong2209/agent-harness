import threading
import time
import pytest
from harness.normalize import DNS_TIMEOUT, NormalizeError, resolve_public

PUBLIC = "93.184.216.34"

def test_default_dns_timeout_is_five_seconds():
    assert DNS_TIMEOUT == 5.0

def test_resolver_that_answers_in_time_is_used():
    assert resolve_public("a.com", lambda host: [PUBLIC], timeout=1) == (PUBLIC,)

def test_resolver_that_hangs_is_blocked_after_the_timeout():
    release = threading.Event()

    def resolver(host):
        release.wait(5)
        return [PUBLIC]

    started = time.monotonic()
    try:
        with pytest.raises(NormalizeError) as info:
            resolve_public("a.com", resolver, timeout=0.05)
    finally:
        release.set()
    assert info.value.code == "blocked_host"
    assert time.monotonic() - started < 2

def test_resolver_error_is_still_blocked_with_a_timeout():
    def resolver(host):
        raise OSError("no dns")

    with pytest.raises(NormalizeError) as info:
        resolve_public("a.com", resolver, timeout=1)
    assert info.value.code == "blocked_host"

def test_default_timeout_is_used_when_none_is_given():
    assert resolve_public("a.com", lambda host: [PUBLIC]) == (PUBLIC,)

@pytest.mark.parametrize("timeout", [0, -1, None, "1", True, float("nan"), float("inf")])
def test_bad_timeout_is_a_programming_error(timeout):
    with pytest.raises(ValueError):
        resolve_public("a.com", lambda host: [PUBLIC], timeout=timeout)
