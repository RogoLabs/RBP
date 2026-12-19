"""The Debian tracker JSON outgrew MAX_BYTES in December 2026.

Reading it through the shared cap cut the document mid-string, and the feed
failed every run with a JSON parse error that did not say why. These tests pin
the two halves of the fix: Debian reads with its own larger cap, and any body
that passes its cap says so plainly instead of reaching json.loads truncated.
"""
import io
import json

import pytest

from rbp import feeds


class _Resp(io.BytesIO):
    status = 200
    headers = {}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _serve(monkeypatch, body):
    monkeypatch.setattr(feeds, "_url_ok", lambda url: True)
    monkeypatch.setattr(feeds._OPENER, "open", lambda req, timeout=None: _Resp(body))
    monkeypatch.setattr(feeds.time, "sleep", lambda s: None)


def test_body_over_cap_raises_cap_error(monkeypatch):
    _serve(monkeypatch, json.dumps({"k": "x" * 200}).encode())
    with pytest.raises(feeds.BodyTooLarge, match="cap"):
        feeds._get("https://example.org/doc.json", max_bytes=50)


def test_body_under_cap_parses(monkeypatch):
    _serve(monkeypatch, b'{"k": 1}')
    data, status, _ = feeds._get("https://example.org/doc.json", max_bytes=50)
    assert data == {"k": 1} and status == 200


def test_debian_reads_with_its_own_cap(monkeypatch):
    seen = {}

    def fake(url, **kw):
        seen.update(kw)
        return {"openssl": {"CVE-2026-0001": {"description": "d"}}}, 200, {}

    monkeypatch.setattr(feeds, "_get", fake)
    rows = feeds.feed_debian({2026})
    assert seen["max_bytes"] == feeds.DEBIAN_MAX_BYTES > feeds.MAX_BYTES
    assert [r["cve_id"] for r in rows] == ["CVE-2026-0001"]
