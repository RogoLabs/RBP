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


_REAL_DOH = feeds._doh_lookup


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    feeds._reset_dns_cache()
    monkeypatch.setattr(feeds.time, "sleep", lambda s: None)
    # Hermetic: the DoH fallback never reaches the network from a test. Tests
    # of the fallback install their own answer, or call _REAL_DOH with urlopen
    # stubbed.
    monkeypatch.setattr(feeds, "_doh_lookup",
                        lambda host: ([], "fallback stubbed out in tests"))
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
    # api.github.com is a feed host, so the refusal also says the DoH fallback
    # was asked and did not help.
    assert feeds._url_refusal(GH).startswith(
        f"api.github.com resolves to non-public address {addr}, and the "
        "DNS-over-HTTPS fallback did not help")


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


# --------------------------------------------------------------------------
# the DNS-over-HTTPS second opinion (2026-12-25)
# --------------------------------------------------------------------------
#
# Two scheduled runs in a row, the runner's resolver answered 127.0.0.2 for
# api.github.com and nothing else. That is a lookup that succeeded, so the
# retry above never fired. For the feeds' own hosts, a non-public answer is
# now put to a public DoH resolver; for any other host it is refused as before.

def _doh(monkeypatch, answer):
    calls = []

    def fake(host):
        calls.append(host)
        return answer
    monkeypatch.setattr(feeds, "_doh_lookup", fake)
    return calls


def test_a_loopback_answer_for_a_feed_host_is_put_to_doh(monkeypatch, capsys):
    _use(monkeypatch, _Resolver(["127.0.0.2"]))
    calls = _doh(monkeypatch, (["140.82.112.6"], ""))
    assert feeds._url_ok(GH)
    assert feeds._public_ips("api.github.com") == ["140.82.112.6"]
    assert calls == ["api.github.com"]
    assert feeds.DNS_FALLBACKS == {"api.github.com": "127.0.0.2"}
    assert "127.0.0.2" in capsys.readouterr().out


def test_the_fallback_answer_is_cached_like_any_good_answer(monkeypatch):
    r = _use(monkeypatch, _Resolver(["127.0.0.2"]))
    calls = _doh(monkeypatch, (["140.82.112.6"], ""))
    for _ in range(1875):
        assert feeds._url_ok(GH)
    assert r.calls == 1 and calls == ["api.github.com"]


def test_a_host_not_on_the_list_is_still_refused(monkeypatch):
    _use(monkeypatch, _Resolver(["127.0.0.2"]))
    calls = _doh(monkeypatch, (["93.184.216.34"], ""))
    reason = feeds._url_refusal("https://attacker.example/x")
    assert "non-public address 127.0.0.2" in reason
    assert calls == []


def test_a_fallback_that_also_fails_keeps_the_refusal_and_says_why(monkeypatch):
    _use(monkeypatch, _Resolver(["127.0.0.2"]))
    _doh(monkeypatch, ([], "1.1.1.1: timed out"))
    reason = feeds._url_refusal(GH)
    assert "127.0.0.2" in reason and "1.1.1.1: timed out" in reason


def test_a_public_answer_never_asks_doh(monkeypatch):
    _use(monkeypatch, _Resolver(["140.82.112.6"]))
    calls = _doh(monkeypatch, (["1.2.3.4"], ""))
    assert feeds._url_ok(GH)
    assert calls == []


class _Resp:
    def __init__(self, body):
        self.body = body

    def read(self, n=-1):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_doh_answers_are_held_to_the_same_public_test(monkeypatch):
    import json
    bodies = iter([
        json.dumps({"Answer": [{"type": 1, "data": "10.0.0.5"}]}).encode(),
        json.dumps({"Answer": [{"type": 5, "data": "x.example."},
                               {"type": 1, "data": "140.82.112.6"}]}).encode(),
    ])
    monkeypatch.setattr(feeds.urllib.request, "urlopen",
                        lambda req, timeout=None: _Resp(next(bodies)))
    ips, why = _REAL_DOH("api.github.com")
    assert ips == ["140.82.112.6"] and why == ""


def test_doh_that_only_answers_private_gives_nothing(monkeypatch):
    import json
    body = json.dumps({"Answer": [{"type": 1, "data": "127.0.0.2"}]}).encode()
    monkeypatch.setattr(feeds.urllib.request, "urlopen",
                        lambda req, timeout=None: _Resp(body))
    ips, why = _REAL_DOH("api.github.com")
    assert ips == [] and "non-public answer 127.0.0.2" in why


def test_public_fallback_ignores_hosts_not_on_the_list(monkeypatch):
    calls = _doh(monkeypatch, (["1.2.3.4"], ""))
    assert feeds.public_fallback("attacker.example") == []
    assert calls == []


def test_every_https_host_written_in_feeds_is_on_the_fallback_list():
    import pathlib
    import re
    src = pathlib.Path(feeds.__file__).read_text(encoding="utf-8")
    hosts = set(re.findall(r"https://([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)", src))
    hosts -= {h for h in hosts if re.fullmatch(r"[0-9.]+", h)}   # the DoH IPs
    missing = sorted(hosts - feeds._DNS_FALLBACK_HOSTS)
    assert not missing, (
        f"{missing} are fetched by rbp/feeds.py but not on _DNS_FALLBACK_HOSTS, "
        "so a runner DNS failure for them would still empty their feed")
