"""`roster.refresh()`, the weekly re-pin run by .github/workflows/roster.yml.

The pinned roster is the coverage denominator, so the refresh must write the
committed format exactly (a reformatted file is a diff nobody asked for), must
not commit when nothing changed, and must not let a bad fetch empty the
denominator. Every test drives refresh() against a temporary copy with a fake
fetch; none touches the network or the real file.
"""
from __future__ import annotations

import json

import pytest

from rbp import roster


def _pinned(tmp_path, names):
    doc = roster.build([{"shortName": n, "organizationName": f"{n} Inc."} for n in names],
                       "2026-11-01")
    path = tmp_path / "cna_roster.json"
    path.write_text(json.dumps(doc, indent=1, ensure_ascii=True))
    return path


def _live(names):
    return lambda: [{"shortName": n, "organizationName": f"{n} Inc.", "cnaID": "x"}
                    for n in names]


def test_refresh_reports_and_writes_what_changed(tmp_path):
    path = _pinned(tmp_path, ["adobe", "Bareos", "WSO2"])
    added, removed = roster.refresh(path, "2026-12-24", _live(["adobe", "Bareos", "Vim"]))
    assert (added, removed) == (["Vim"], ["WSO2"])
    r = roster.load(str(path))
    assert r["names"] == {"adobe", "Bareos", "Vim"}
    assert r["count"] == 3
    assert r["fetched"] == "2026-12-24"


def test_an_unchanged_roster_writes_nothing(tmp_path):
    path = _pinned(tmp_path, ["adobe", "Bareos"])
    before = path.read_text()
    assert roster.refresh(path, "2026-12-24", _live(["Bareos", "adobe"])) == ([], [])
    assert path.read_text() == before, "a date-only change must not produce a commit"


def test_a_bad_fetch_cannot_empty_the_denominator(tmp_path):
    path = _pinned(tmp_path, [f"cna{i}" for i in range(10)])
    before = path.read_text()
    with pytest.raises(ValueError, match="bad fetch"):
        roster.refresh(path, "2026-12-24", _live(["cna1", "cna2"]))
    with pytest.raises(ValueError):
        roster.refresh(path, "2026-12-24", lambda: {"error": "rate limited"})
    assert path.read_text() == before


def test_the_written_file_is_the_committed_format(tmp_path):
    """Sorted case-insensitively, one indent, ASCII-escaped, no trailing newline:
    the format of rbp/roster_data/cna_roster.json, so a refresh diff shows only
    the CNAs that moved."""
    path = _pinned(tmp_path, ["zeta"])
    roster.refresh(path, "2026-12-24", _live(["zeta", "Alpha", "beta", "Dassault Systèmes"]))
    raw = path.read_text()
    doc = json.loads(raw)
    assert [c["short_name"] for c in doc["cnas"]] == ["Alpha", "beta", "Dassault Systèmes", "zeta"]
    assert list(doc) == ["source", "fetched", "count", "cnas"]
    assert raw == json.dumps(doc, indent=1, ensure_ascii=True)


def test_the_real_roster_is_already_in_that_format():
    raw = open(roster.ROSTER_PATH).read()
    doc = json.loads(raw)
    assert raw == json.dumps(doc, indent=1, ensure_ascii=True)
    assert doc["cnas"] == sorted(doc["cnas"], key=lambda c: c["short_name"].lower())
    assert doc["count"] == len(doc["cnas"])


def test_entries_without_a_short_name_or_repeated_are_dropped():
    doc = roster.build([{"shortName": "a", "organizationName": "A"},
                        {"shortName": "", "organizationName": "nameless"},
                        {"organizationName": "missing"},
                        {"shortName": "a", "organizationName": "A again"}], "2026-12-24")
    assert doc["cnas"] == [{"short_name": "a", "organization": "A"}]
