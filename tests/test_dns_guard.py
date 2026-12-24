"""The SSRF guard's DNS handling, after the 2026-12-22 and 2026-12-24 failures.

In both runs every api.github.com request was refused as "non-https/internal",
ghsa, ghsa-repos and mozilla published 0 ids, and verify failed the build; the
runs either side were clean and no code had changed. The guard re-resolved the
host on every request and gave the same answer for "the lookup failed" as for
"the host is internal", so a resolver blip read as an SSRF block and the log
could not say which it was.

These tests drive `_resolve_public` and the fetch helpers with a fake resolver:
a lookup that fails once is retried, a host that resolved public is not looked
up again for every request, a host that cannot be resolved fails fast after one
round of retries, and every refusal names its reason. The guard itself is no
looser: an internal answer is still refused, whole.
"""
from __future__ import annotations

import socket

import pytest

from rbp import feeds


def _info(addr):
    family = socket.AF_INET6 if ":" in addr else socket.AF_INET
    return (family, socket.SOCK_STREAM, 6, "", (addr, 0))


class _Resolver:
    """Answers from a script: each call takes the next entry, the last repeats.
    An entry is a list of addresses, or an exception to raise."""

    def __init__(self, *script):
        self.script = list(script)
        self.calls = 0

    def __call__(self, host, port, *a, **kw):
        step = self.script[min(self.calls, len(self.script) - 1)]
        self.calls += 1
        if isinstance(step, BaseException):
            raise step
        return [_info(a) for a in step]


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    feeds._reset_dns_cache()
    monkeypatch.setattr(feeds.time, "sleep", lambda s: None)
    yield
    feeds._reset_dns_cache()


def _use(monkeypatch, resolver):
    monkeypatch.setattr(feeds.socket, "getaddrinfo", resolver)
    return resolver


GH = "https://api.github.com/advisories?per_page=100"


def test_a_lookup_that_fails_once_is_retried(monkeypatch):
    r = _use(monkeypatch, _Resolver(socket.gaierror(-3, "Temporary failure"),
                                     ["140.82.112.6"]))
    assert feeds._url_ok(GH)
    assert r.calls == 2


def test_a_public_host_is_not_resolved_again_for_every_request(monkeypatch):
    r = _use(monkeypatch, _Resolver(["140.82.112.6"]))
    for _ in range(1875):
        assert feeds._url_ok(GH)
    assert r.calls == 1


def test_a_blip_after_the_first_lookup_does_not_empty_the_feed(monkeypatch):
    """The failure mode of the two bad runs: had the host resolved once, the
    rest of the run would have gone on using it."""
    _use(monkeypatch, _Resolver(["140.82.112.6"], socket.gaierror(-2, "Name unknown")))
    assert feeds._url_ok(GH)
    assert all(feeds._url_ok(GH) for _ in range(100))


def test_an_unresolvable_host_is_refused_with_the_dns_reason(monkeypatch):
    r = _use(monkeypatch, _Resolver(socket.gaierror(-2, "Name or service not known")))
    reason = feeds._url_refusal(GH)
    assert "DNS lookup for api.github.com failed" in reason
    assert "Name or service not known" in reason
    assert r.calls == feeds._DNS_ATTEMPTS


def test_an_unresolvable_host_fails_fast_after_one_round_of_retries(monkeypatch):
    r = _use(monkeypatch, _Resolver(socket.gaierror(-2, "Name or service not known")))
    for _ in range(1875):
        assert not feeds._url_ok(GH)
    assert r.calls == feeds._DNS_ATTEMPTS


def test_an_unresolvable_host_is_tried_again_once_the_failure_expires(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(feeds.time, "monotonic", lambda: clock[0])
    _use(monkeypatch, _Resolver(socket.gaierror(-2, "down"), socket.gaierror(-2, "down"),
                                 socket.gaierror(-2, "down"), ["140.82.112.6"]))
    assert not feeds._url_ok(GH)
    clock[0] += feeds._DNS_FAIL_TTL_SECONDS + 1
    assert feeds._url_ok(GH)


@pytest.mark.parametrize("addr", ["10.0.0.5", "127.0.0.1", "169.254.169.254",
                                  "0.0.0.0", "::1", "fd00::1"])
def test_an_internal_address_is_still_refused_and_says_so(monkeypatch, addr):
    _use(monkeypatch, _Resolver([addr]))
    assert not feeds._url_ok(GH)
    assert feeds._url_refusal(GH) == f"api.github.com resolves to non-public address {addr}"


def test_one_internal_record_refuses_the_whole_host(monkeypatch):
    _use(monkeypatch, _Resolver(["140.82.112.6", "10.0.0.5"]))
    assert not feeds._url_ok(GH)
    assert feeds._public_ips("api.github.com") == []


def test_an_internal_answer_is_not_cached_as_public(monkeypatch):
    _use(monkeypatch, _Resolver(["10.0.0.5"], ["140.82.112.6"]))
    assert not feeds._url_ok(GH)
    assert not feeds._url_ok(GH)        # held for the failure TTL, not flipped


def test_non_https_is_refused_without_a_lookup(monkeypatch):
    r = _use(monkeypatch, _Resolver(["140.82.112.6"]))
    assert feeds._url_refusal("http://api.github.com/x") == "scheme is http, not https"
    assert feeds._url_refusal("file:///etc/passwd") == "scheme is file, not https"
    assert r.calls == 0


def test_the_fetch_helpers_raise_with_the_reason(monkeypatch):
    _use(monkeypatch, _Resolver(socket.gaierror(-3, "Temporary failure in name resolution")))
    for helper in (feeds._get, feeds._get_text):
        with pytest.raises(ValueError) as e:
            helper(GH)
        msg = str(e.value)
        assert "SSRF guard" in msg and "DNS lookup" in msg
        assert "internal" not in msg


def test_reset_health_clears_the_dns_cache(monkeypatch):
    r = _use(monkeypatch, _Resolver(["140.82.112.6"]))
    assert feeds._url_ok(GH)
    feeds.reset_health()
    assert feeds._url_ok(GH)
    assert r.calls == 2
