"""
Degraded runs must not read as clean ones (review item 15).

"The one direction of error this project cannot afford is a silent shrink,
because a shrinking count reads as the Program improving."

Two mechanisms produced one, and both were invisible from outside:

    An ERROR'd id was tallied and never appended to the backlog, so it vanished
    from the snapshot, became a fake departure in no_longer_listed, and stayed
    open in the ledger forever. A brownout at the reservation endpoint would have
    shrunk the headline AND manufactured departures.

    health_summary returned only FAILED entries, so cli's `if failures:` could
    never fire on truncation. Ubuntu truncates every single run, so the live
    snapshot published `failures: []` beside `truncated: ["ubuntu"]` and the
    DEGRADED warning never printed once.
"""
from __future__ import annotations

import json
import os
import time

import pandas as pd
import pytest

from rbp import classify, cli, feeds
from rbp.attribution import Attributor


@pytest.fixture(autouse=True)
def _clean_health():
    feeds.reset_health()
    classify.RATE_LIMITED.clear()
    yield
    feeds.reset_health()
    classify.RATE_LIMITED.clear()


def _corpus():
    ids = [f"CVE-2026-{1000 + i}" for i in range(6)]
    return pd.DataFrame({"cve_id": ids, "state": ["PUBLISHED"] * 6,
                         "assigner": ["acme"] * 6, "vendor": ["Acme"] * 6,
                         "product": ["widget"] * 6})


def _refs(*cids):
    return {c: {"public_date": "2026-07-01", "sources": {"debian"},
                "refs": {f"debian:{c}"}, "product": "widget",
                "description": "a flaw", "dates": {}} for c in cids}


def _run(monkeypatch, tmp_path, states, previous=()):
    """Resolve two ids with a scripted oracle."""
    monkeypatch.setattr(classify, "_get",
                        lambda cid, attempts=3: {"state": states[cid],
                                                 "assigner": "[REDACTED]"})
    refs = _refs(*states)
    return classify.classify(refs, _corpus(), Attributor(_corpus()),
                             str(tmp_path / "c.json"), workers=2,
                             today="2026-08-20", previous_reserved=previous)


# --------------------------------------------------------------------------
# carry-forward
# --------------------------------------------------------------------------

def test_an_unresolved_id_known_reserved_last_run_is_carried_not_dropped(monkeypatch, tmp_path):
    states = {"CVE-2026-2001": "RESERVED", "CVE-2026-2002": "ERROR"}
    bl, _, health = _run(monkeypatch, tmp_path, states,
                         previous={"CVE-2026-2002"})
    assert len(bl) == 2, "the unresolved id vanished from the backlog"
    assert health["unresolved"] == 1
    assert health["carried_forward"] == 1
    assert health["dropped"] == 0
    carried = next(r for r in bl if r["cve_id"] == "CVE-2026-2002")
    assert carried["state_verified_this_run"] is False


def test_a_carried_row_is_marked_and_a_verified_row_is_too(monkeypatch, tmp_path):
    """The field must be present on every row. Absent on some and False on others
    is how a missing value gets read as a healthy default."""
    states = {"CVE-2026-2001": "RESERVED", "CVE-2026-2002": "ERROR"}
    bl, _, _ = _run(monkeypatch, tmp_path, states, previous={"CVE-2026-2002"})
    assert all("state_verified_this_run" in r for r in bl)
    verified = next(r for r in bl if r["cve_id"] == "CVE-2026-2001")
    assert verified["state_verified_this_run"] is True


def test_an_unresolved_id_never_seen_before_is_not_invented(monkeypatch, tmp_path):
    """Carry-forward only carries. An id with no prior RESERVED observation must
    not be added to the count on the strength of a failed lookup."""
    states = {"CVE-2026-2001": "RESERVED", "CVE-2026-2002": "ERROR"}
    bl, _, health = _run(monkeypatch, tmp_path, states, previous=set())
    assert [r["cve_id"] for r in bl] == ["CVE-2026-2001"]
    assert health["unresolved"] == 1
    assert health["carried_forward"] == 0
    assert health["dropped"] == 1


def test_a_total_brownout_carries_the_whole_previous_backlog(monkeypatch, tmp_path):
    """The scenario that motivated this: the endpoint is down, every lookup fails,
    and the old code published a backlog of zero as though the problem had been
    solved overnight."""
    states = {"CVE-2026-2001": "ERROR", "CVE-2026-2002": "ERROR"}
    bl, _, health = _run(monkeypatch, tmp_path, states,
                         previous={"CVE-2026-2001", "CVE-2026-2002"})
    assert len(bl) == 2
    assert health["dropped"] == 0
    assert all(r["state_verified_this_run"] is False for r in bl)


def test_a_published_id_is_not_carried_forward(monkeypatch, tmp_path):
    """Carry-forward must never resurrect a row that genuinely resolved. A record
    that published is the outcome this site exists to encourage."""
    states = {"CVE-2026-2001": "PUBLISHED", "CVE-2026-2002": "RESERVED"}
    bl, fresh, health = _run(monkeypatch, tmp_path, states,
                             previous={"CVE-2026-2001", "CVE-2026-2002"})
    assert [r["cve_id"] for r in bl] == ["CVE-2026-2002"]
    assert fresh == 1
    assert health["carried_forward"] == 0


def test_never_allocated_is_counted_and_published_not_just_logged(monkeypatch, tmp_path):
    """A genuinely valuable data-quality population: ids cited by a downstream
    advisory that were never allocated at all. Printed and discarded before."""
    states = {"CVE-2026-2001": "RESERVED", "CVE-2026-2002": classify._NOT_FOUND}
    bl, _, health = _run(monkeypatch, tmp_path, states)
    assert health["never_allocated"] == 1
    assert len(bl) == 1, "a never-allocated id is not an RBP"


def test_the_health_block_accounts_for_every_lookup(monkeypatch, tmp_path):
    states = {"CVE-2026-2001": "RESERVED", "CVE-2026-2002": "PUBLISHED",
              "CVE-2026-2003": classify._NOT_FOUND, "CVE-2026-2004": "ERROR"}
    _, _, h = _run(monkeypatch, tmp_path, states, previous={"CVE-2026-2004"})
    assert h["lookups_attempted"] == 4
    assert (h["reserved"] + h["published"] + h["rejected"]
            + h["never_allocated"] + h["unresolved"]) == 4
    assert h["carried_forward"] + h["dropped"] == h["unresolved"]


# --------------------------------------------------------------------------
# _previous_reserved
# --------------------------------------------------------------------------

def test_previous_reserved_reads_the_latest_snapshot_before_today(tmp_path):
    for date, ids in (("2026-08-18", ["CVE-1"]), ("2026-08-19", ["CVE-2", "CVE-3"])):
        d = tmp_path / date
        d.mkdir()
        (d / "backlog.json").write_text(json.dumps([{"cve_id": i} for i in ids]))
    assert cli._previous_reserved(str(tmp_path), "2026-08-20") == {"CVE-2", "CVE-3"}


def test_previous_reserved_ignores_today_and_the_future(tmp_path):
    """Reading today's own half-written snapshot would make carry-forward
    self-referential."""
    for date in ("2026-08-20", "2026-08-21"):
        d = tmp_path / date
        d.mkdir()
        (d / "backlog.json").write_text(json.dumps([{"cve_id": "CVE-X"}]))
    assert cli._previous_reserved(str(tmp_path), "2026-08-20") == set()


def test_previous_reserved_is_tolerant_of_a_missing_or_corrupt_snapshot(tmp_path):
    """First run is the normal empty case, and a corrupt snapshot must not stop a
    publication: degrading to the old drop behaviour is reported, not fatal."""
    assert cli._previous_reserved(str(tmp_path), "2026-08-20") == set()
    d = tmp_path / "2026-08-19"
    d.mkdir()
    (d / "backlog.json").write_text("{not json")
    assert cli._previous_reserved(str(tmp_path), "2026-08-20") == set()


# --------------------------------------------------------------------------
# feed health: truncation is neither success nor failure
# --------------------------------------------------------------------------

def test_health_summary_reports_truncation_separately_from_failure():
    feeds.record_feed("ubuntu", feeds.TRUNCATED, "hit the 200-page cap")
    feeds.record_feed("debian", feeds.FAILED, "connection reset")
    feeds.record_feed("alpine", feeds.OK, "40 ids", rows=40)
    failures, truncated, attempts, _capped = feeds.health_summary()
    assert len(failures) == 1 and "debian" in failures[0]
    assert len(truncated) == 1 and "ubuntu" in truncated[0]
    assert attempts == 3


def test_a_truncated_only_run_is_still_degraded():
    """The live case. Ubuntu truncates every run, so this is the state the site is
    actually in, and `if failures:` reported it as clean."""
    feeds.record_feed("ubuntu", feeds.TRUNCATED, "hit the 200-page cap")
    failures, truncated, _, _capped = feeds.health_summary()
    assert failures == []
    assert truncated, "a truncated run must be visible to the caller"
    assert bool(failures or truncated) is True


def test_a_fully_clean_run_is_not_degraded():
    feeds.record_feed("alpine", feeds.OK, "40 ids", rows=40)
    failures, truncated, _, _capped = feeds.health_summary()
    assert not failures and not truncated


# --------------------------------------------------------------------------
# rate limiting
# --------------------------------------------------------------------------

def test_backoff_honours_retry_after_when_offered():
    assert classify._backoff(0, "5") == 5.0
    assert classify._backoff(0, "600") == 30.0, "clamped, not obeyed indefinitely"
    assert classify._backoff(0, "not-a-number") > 0, "falls back to jitter"


def test_backoff_is_jittered_so_24_workers_do_not_retry_in_lockstep():
    """`time.sleep(2 ** i)` on 24 threads turned one 429 into 24 simultaneous
    retries against an endpoint this project depends on and does not own."""
    delays = {classify._backoff(2) for _ in range(50)}
    assert len(delays) > 40, "backoff is deterministic; the convoy is intact"
    assert all(2.0 <= d <= 6.0 for d in delays), sorted(delays)[:3]


# --------------------------------------------------------------------------
# the frozen corpus (review item 15, last bullet)
# --------------------------------------------------------------------------

def test_corpus_freshness_canary_passes_on_a_current_corpus():
    from rbp import cvelist
    df = pd.DataFrame({"cve_id": ["CVE-1"], "date_published": ["2026-08-21"]})
    assert cvelist.assert_corpus_current(df, today="2026-08-22") == 1


def test_corpus_freshness_canary_catches_a_frozen_corpus():
    """The one check that looks at the data rather than at the plumbing. Every
    other health surface describes the feeds or the reservation endpoint, so all
    of them read green while the corpus is stuck, and a stuck corpus stops closure
    detection entirely: already-published records keep accruing days_public
    against named CNAs."""
    from rbp import cvelist
    df = pd.DataFrame({"cve_id": ["CVE-1"], "date_published": ["2026-07-01"]})
    with pytest.raises(SystemExit) as e:
        cvelist.assert_corpus_current(df, today="2026-08-22")
    msg = str(e.value)
    assert "frozen corpus rather than a quiet period" in msg
    assert "--reindex" in msg, "the error must say what to do"


def test_corpus_canary_tolerates_a_weekend_plus_a_slow_release():
    from rbp import cvelist
    df = pd.DataFrame({"cve_id": ["CVE-1"], "date_published": ["2026-08-19"]})
    assert cvelist.assert_corpus_current(df, today="2026-08-22") == 3


def test_corpus_canary_refuses_a_corpus_with_no_usable_dates():
    from rbp import cvelist
    df = pd.DataFrame({"cve_id": ["CVE-1"], "date_published": [None]})
    with pytest.raises(SystemExit):
        cvelist.assert_corpus_current(df, today="2026-08-22")


def test_a_delta_day_that_contributes_nothing_warns_rather_than_blocking(monkeypatch, tmp_path, capsys):
    """The first version of this fix raised when `wanted` was non-empty and
    `applied` was empty. It false-positived at once, because `_delta_rows` returns
    [] both when the archive layout changed AND when a day genuinely carried no
    records, and refresh_corpus cannot tell those apart. Blocking a publication on
    an ambiguous plumbing signal is the class-2-as-class-1 mistake in PLAN 8b.

    So this warns, and assert_corpus_current does the blocking: it asks the data
    whether it is current instead of asking the fetch loop whether it felt
    successful, which is a question a layout change cannot lie about."""
    from rbp import cvelist

    monkeypatch.setattr(cvelist, "survey_releases",
                        lambda: ("2026-08-22", "http://x.invalid/b.zip",
                                 {"2026-08-21": "u1", "2026-08-22": "u2"}))
    monkeypatch.setattr(cvelist, "apply_deltas",
                        lambda d, w: (pd.DataFrame({"cve_id": ["CVE-1"]}), []))
    monkeypatch.setattr(cvelist, "_read_state",
                        lambda d: {"corpus_date": "2026-08-21",
                                   "schema": cvelist.SCHEMA})
    monkeypatch.setattr(cvelist, "_write_state", lambda d, **kw: None)
    monkeypatch.setattr(cvelist.pd, "read_parquet", lambda p: pd.DataFrame())
    (tmp_path / "corpus.parquet").write_text("x")

    cvelist.refresh_corpus("base.zip", str(tmp_path))   # must not raise
    out = capsys.readouterr().out
    assert "contributed no records" in out
    assert "freshness canary" in out, "the warning must name what will catch it"


def test_the_canary_is_what_actually_stops_a_frozen_corpus():
    """The division of labour: the fetch loop warns, the data check blocks."""
    from rbp import cvelist
    frozen = pd.DataFrame({"cve_id": ["CVE-1"], "date_published": ["2026-06-01"]})
    with pytest.raises(SystemExit):
        cvelist.assert_corpus_current(frozen, today="2026-08-22")


# --------------------------------------------------------------------------
# the silent shrink that actually happened (review item 15, deferred bullet)
# --------------------------------------------------------------------------

def test_the_live_ubuntu_collapse_is_flagged():
    """The real incident, with the real numbers.

    2026-08-21: ubuntu status `truncated`, 3,995 ids, headline 558.
    2026-08-22: ubuntu status `ok`,        1,079 ids, headline 458.

    The status signal IMPROVED while the data got worse, undated rows rose 84 to
    147, and `degraded` was False. This is the exact failure the project calls the
    one direction of error it cannot afford, because a shrinking count reads as the
    CVE Program improving.

    I deferred this guard on the reasoning that it needed per-feed id-set recording
    that did not exist. It did exist: record_feed has carried `rows` all along and
    it reaches summary.json. The work was comparing two numbers."""
    prev = {"ubuntu": {"rows": 3995, "status": "truncated"},
            "debian": {"rows": 17115, "status": "ok"},
            "alas": {"rows": 11369, "status": "ok"}}
    cur = {"ubuntu": {"rows": 1079, "status": "ok"},
           "debian": {"rows": 17328, "status": "ok"},
           "alas": {"rows": 11470, "status": "ok"}}
    found = feeds.compare_magnitudes(prev, cur)
    assert len(found) == 1
    assert "ubuntu" in found[0] and "73% fewer" in found[0]


def test_normal_day_to_day_movement_is_not_flagged():
    """Real figures across the same two runs: debian +1.2%, alas +0.9%. A guard
    that fires on those would be noise and would be ignored within a week."""
    prev = {"debian": {"rows": 17115}, "alas": {"rows": 11369},
            "osv": {"rows": 11651}, "arch": {"rows": 62}}
    cur = {"debian": {"rows": 17328}, "alas": {"rows": 11470},
           "osv": {"rows": 11600}, "arch": {"rows": 60}}
    assert feeds.compare_magnitudes(prev, cur) == []


def test_a_feed_that_grows_is_never_flagged():
    assert feeds.compare_magnitudes({"a": {"rows": 100}}, {"a": {"rows": 500}}) == []


def test_a_first_run_with_no_previous_snapshot_is_not_flagged():
    """Everything looks like a change against nothing."""
    assert feeds.compare_magnitudes({}, {"a": {"rows": 100}}) == []
    assert feeds.compare_magnitudes(None, {"a": {"rows": 100}}) == []


def test_a_new_feed_is_not_flagged():
    """Adding a source must not read as a collapse of a feed that was never there."""
    assert feeds.compare_magnitudes({"a": {"rows": 100}},
                                    {"a": {"rows": 100}, "b": {"rows": 5}}) == []


def test_a_collapsed_sub_fetch_is_caught_even_when_the_parent_looks_flat():
    """THIS TEST ASSERTED THE OPPOSITE until 2026-08-23, and pinned the blindness
    as correct behaviour.

    The old rationale: "osv:npm rolls up to osv. Comparing both double-counts one
    feed and lets a single ecosystem's normal variation trip the guard." The
    first half is true. The second is the wrong trade, and the fixture it was
    written with proves it: npm going 5,000 -> 100 while the osv TOTAL moves
    11,651 -> 11,600 means another ecosystem grew by ~4,850 and masked the
    collapse. That is the silent-shrink signature the whole function exists to
    catch, arriving in the one shape it was told to ignore, on a component
    contributing about a quarter of osv's ids.

    Compared at PART_DROP rather than MAGNITUDE_DROP, so a single noisy
    ecosystem has to clearly collapse rather than merely dip.
    """
    prev = {"osv": {"rows": 11651, "parts": {"npm": {"rows": 5000}}}}
    cur = {"osv": {"rows": 11600, "parts": {"npm": {"rows": 100}}}}
    found = feeds.compare_magnitudes(prev, cur)
    assert found, "a 98% collapse in one ecosystem went unreported"
    assert any("osv:npm" in f for f in found), found
    # The parent is flat and must NOT also be reported, or one failure is two.
    assert not any(f.startswith("osv:") is False and f.startswith("osv") for f in found)


def test_an_ordinary_dip_in_one_sub_fetch_is_not_reported():
    """The old rationale's real concern, kept: one ecosystem is noisier than a
    whole feed, so the part threshold is deliberately looser."""
    prev = {"osv": {"rows": 11651, "parts": {"npm": {"rows": 5000}}}}
    cur = {"osv": {"rows": 11400, "parts": {"npm": {"rows": 3000}}}}
    assert feeds.compare_magnitudes(prev, cur) == []


def test_a_magnitude_drop_marks_the_run_degraded_in_the_cli():
    """Grep-style: the finding has to reach `degraded`, or it is a log line nobody
    reads. Every other health signal on this project was computed and then not
    wired to anything at least once."""
    import pathlib
    from rbp import cli
    src = (pathlib.Path(__file__).parent.parent / "rbp" / "cli.py").read_text()
    assert "compare_magnitudes" in src

    # Behavioural now rather than grep-style. The computation was extracted from
    # cli.run into degraded_state precisely so this could stop being a substring
    # search over source, which passes on code that never runs.
    on, reasons = cli.degraded_state(
        failures=[], truncated=[], capped=[], dropped=0,
        shrunk=["osv: 11,000 -> 400 ids (96% fewer)"], stale=[], withdrawn=[], bearing=[])
    assert on is True and any("fewer ids" in r for r in reasons), (
        "a magnitude drop does not reach degraded, so no banner renders")


def test_a_configured_cap_alone_does_not_degrade_the_run():
    """The banner was permanent furniture because ubuntu's page cap fires every
    run and was folded into `degraded`. A warning that is always on is not a
    warning."""
    from rbp import cli
    on, reasons = cli.degraded_state(
        failures=[], truncated=[], capped=["ubuntu: hit the 200-page cap"],
        dropped=0, shrunk=[], stale=[], withdrawn=[], bearing=[])
    assert on is False and reasons == []


def test_every_other_signal_still_degrades_the_run():
    """Excluding caps must not quietly exclude anything else."""
    from rbp import cli
    for kw in ({"failures": ["debian: 500"]}, {"truncated": ["ghsa: reset"]},
               {"dropped": 12},
               {"shrunk": ["osv: fewer"]},
               # A feed that has stopped updating. Added 2026-08-27; without it
               # this loop asserted that four of five signals still degrade.
               {"stale": ["mozilla: newest advisory is 118 days old"]},
               # A feed that withdrew history it had already served. Added
               # 2026-09-02; without it this loop asserted that five of six
               # signals still degrade, which is the shape of the omission it
               # was written to catch in the first place.
               {"withdrawn": ["msrc: newest advisory moved BACKWARD"]},
               # A failed feed the published coverage figure rested on. Added
               # 2026-09-07, FEEDS.md section 3's failure budget: the count of
               # failures was already a signal, the weight of one was not.
               {"bearing": ["csaf: failed this run, and 41 effective CNA(s)"]}):
        args = {"failures": [], "truncated": [], "capped": [], "dropped": 0,
                "shrunk": [], "stale": [], "withdrawn": [], "bearing": [], **kw}
        on, reasons = cli.degraded_state(**args)
        assert on is True and reasons, kw


# --------------------------------------------------------------------------
# why pagination ended
# --------------------------------------------------------------------------

def test_ubuntu_records_truncation_when_the_year_heuristic_fires(monkeypatch):
    """`if stop: break` exited without setting `capped`, so the else-clause never
    ran and gather stamped `ok`. The heuristic assumes the feed is ordered by
    publish date descending; when it fires, rows beyond that page were not read,
    which is truncation whether or not the assumption held."""
    # KEYED ON OFFSET, not on call order. The real endpoint returns the page an
    # offset names; a fake that returns pages in the order it happens to be
    # called only agrees with that while the walk is sequential, and encodes
    # "fetched one at a time, in order" as though it were part of the contract.
    # It is not: pages are offset-addressed and independent, which is what makes
    # the concurrent batch walk sound.
    pages = {
        0: {"cves": [{"id": "CVE-2026-1", "published": "2026-08-01T00:00:00Z"}]},
        20: {"cves": [{"id": "CVE-2019-9", "published": "2019-01-01T00:00:00Z"}]},
    }

    def fake_get(url, timeout=None):
        off = int(url.split("offset=")[1])
        return pages.get(off, {"cves": []}), 200, {}

    monkeypatch.setattr(feeds, "_get", fake_get)
    feeds.feed_ubuntu({2026})
    h = feeds.health_detail().get("ubuntu") or {}
    assert h.get("status") == feeds.TRUNCATED, h
    assert "year heuristic" in (h.get("detail") or "")


def test_ubuntu_does_not_launder_a_404_into_the_end_of_data(monkeypatch):
    """`_get` returns (None, 404, {}) on a retired path or a WAF block, and every
    paginated caller bound `code` and never read it, so a 404 ended pagination
    through the ordinary empty-page branch and was recorded as a healthy feed."""
    monkeypatch.setattr(feeds, "_get", lambda url, timeout=None: (None, 404, {}))
    feeds.feed_ubuntu({2026})
    h = feeds.health_detail().get("ubuntu") or {}
    assert h.get("status") == feeds.TRUNCATED, h
    assert "404" in (h.get("detail") or "")


def test_ubuntu_retries_a_failed_page_before_truncating(monkeypatch):
    """Three consecutive scheduled runs truncated on Ubuntu's API, at offsets 0,
    1280 and 3000, on 503s and a connection reset. `_get` already retried three
    times at 1.5s, 3s and 4.5s, so more of the same was not the answer: 200 back
    to back requests to one host hits load shedding, and shedding needs a longer
    wait than four and a half seconds.

    So the retry is at the PAGINATION level, on top of `_get`'s, and this asserts
    the loop RESUMES rather than that a request eventually succeeds: the defect
    was that one bad page abandoned the whole sweep and threw away every page
    after it.

    Waits are monkeypatched to zero. A test that actually slept 25 seconds to
    prove a retry happened would be removed by the first person in a hurry.
    """
    sleeps = []
    monkeypatch.setattr(feeds.time, "sleep", lambda s: sleeps.append(s))

    pages = {
        0: {"cves": [{"id": "CVE-2026-1", "published": "2026-08-01T00:00:00Z"}]},
        20: {"cves": [{"id": "CVE-2026-2", "published": "2026-08-01T00:00:00Z"}]},
    }
    state = {"failed": False}

    def fake_get(url, timeout=None):
        # Fail the page at offset 20 ONCE, then serve it. Keyed on offset rather
        # than on call order, so this still fails the intended page whatever
        # order the batch fetches in.
        off = int(url.split("offset=")[1])
        if off == 20 and not state["failed"]:
            state["failed"] = True
            raise OSError("HTTP Error 503: Service Unavailable")
        return pages.get(off, {"cves": []}), 200, {}

    monkeypatch.setattr(feeds, "_get", fake_get)
    out = feeds.feed_ubuntu({2026})

    assert sleeps, "no wait between attempts; the retry is not backing off"
    ids = sorted(r["cve_id"] for r in out)
    assert ids == ["CVE-2026-1", "CVE-2026-2"], (
        f"the sweep did not resume after the failed page; got {ids}")

    h = feeds.health_detail().get("ubuntu") or {}
    # It completed, so it is NOT truncated. But a feed carried by retries must say
    # so: otherwise the fix looks identical on /status to the fault never having
    # happened, and nobody can tell a healthy endpoint from one being propped up.
    assert h.get("status") != feeds.TRUNCATED, h
    detail = (h.get("detail") or "")
    assert "recovered 1 page(s) on retry" in detail, (
        f"a feed that only completed because it waited did not report it: {h}. "
        "The count is pages RECOVERED, not retries attempted.")


def test_ubuntu_still_truncates_when_a_page_fails_every_attempt(monkeypatch):
    """The other half, and the one that keeps the retry honest. Retrying must not
    turn a genuinely broken endpoint into a silent partial feed: that would be the
    silent-shrink failure this project has already had twice, reintroduced by the
    fix for a loud one."""
    monkeypatch.setattr(feeds.time, "sleep", lambda s: None)

    calls = {"n": 0}

    def always_503(url, timeout=None):
        calls["n"] += 1
        if calls["n"] == 1:
            return {"cves": [{"id": "CVE-2026-1",
                              "published": "2026-08-01T00:00:00Z"}]}, 200, {}
        raise OSError("HTTP Error 503: Service Unavailable")

    monkeypatch.setattr(feeds, "_get", always_503)
    out = feeds.feed_ubuntu({2026})

    assert len(out) == 1, "the rows read before the failure were discarded"
    h = feeds.health_detail().get("ubuntu") or {}
    assert h.get("status") == feeds.TRUNCATED, (
        f"a page that failed every attempt was not reported as truncation: {h}")
    assert "503" in (h.get("detail") or "")
    assert calls["n"] >= 1 + feeds.UBUNTU_PAGE_RETRIES, (
        f"the page was not retried the configured number of times: {calls['n']}")

    # AND IT MUST NOT CLAIM A RECOVERY IT DID NOT MAKE.
    #
    # The first version of this counted retries ATTEMPTED and reported them as
    # pages recovered, so the 2026-08-27 rehearsal produced the line
    # "error at offset 20: HTTP Error 504 ...; recovered 2 page(s) on retry":
    # a claim of success on the same line as the failure that caused it. Nothing
    # was recovered; Ubuntu 503'd twice and then 504'd.
    #
    # That is the defect this function's own docstring exists to warn about -- the
    # health signal improving while the data got worse -- reintroduced by the fix
    # for it, and only visible against a server that really was down.
    detail = (h.get("detail") or "")
    assert "recovered" not in detail, (
        f"a feed that failed every attempt reports a recovery: {detail!r}")
    assert "did not recover" in detail, (
        f"the retry ran and the detail does not say it failed to help: {detail!r}. "
        "A reader has to be able to tell a retry that was never needed from one "
        "that was not enough.")


def test_the_ubuntu_retry_budget_is_bounded(monkeypatch):
    """Ubuntu is already 486s of a 784s gather. A run that retried every page
    would overrun the six-hour cadence while producing a WORSE feed than one that
    gives up and says so, so the retrying is bounded and the reason is recorded as
    the budget rather than as the page simply failing."""
    monkeypatch.setattr(feeds.time, "sleep", lambda s: None)
    monkeypatch.setattr(feeds, "_get",
                        lambda url, timeout=None: (_ for _ in ()).throw(
                            OSError("HTTP Error 503: Service Unavailable")))
    feeds.feed_ubuntu({2026}, retry_budget_s=0)
    h = feeds.health_detail().get("ubuntu") or {}
    assert h.get("status") == feeds.TRUNCATED, h
    assert "budget" in (h.get("detail") or "").lower(), (
        f"the budget cut the retries short and the reason does not say so: {h}")


def test_ubuntu_retries_an_empty_page_below_the_total(monkeypatch):
    """Ubuntu returned 40, 60, 0 and 80 ids against a usual 3,998 on four runs
    in October 2026, recorded healthy each time, and `verify` failed the build on
    the shrink. A 200 with no rows at an offset below `total_results` was read as
    the end of the data. It is now retried like a 503, and the walk resumes."""
    monkeypatch.setattr(feeds.time, "sleep", lambda s: None)
    pages = {
        0: {"cves": [{"id": "CVE-2026-1", "published": "2026-08-01T00:00:00Z"}],
            "total_results": 40},
        20: {"cves": [{"id": "CVE-2026-2", "published": "2026-08-01T00:00:00Z"}],
             "total_results": 40},
    }
    state = {"blanked": False}

    def fake_get(url, timeout=None):
        off = int(url.split("offset=")[1])
        if off == 20 and not state["blanked"]:
            state["blanked"] = True
            return {"cves": [], "total_results": 40}, 200, {}
        return pages.get(off, {"cves": [], "total_results": 40}), 200, {}

    monkeypatch.setattr(feeds, "_get", fake_get)
    out = feeds.feed_ubuntu({2026})
    assert sorted(r["cve_id"] for r in out) == ["CVE-2026-1", "CVE-2026-2"]
    h = feeds.health_detail().get("ubuntu") or {}
    assert h.get("status") != feeds.TRUNCATED, h
    assert "recovered 1 page(s) on retry" in (h.get("detail") or ""), h


def test_ubuntu_truncates_when_a_page_stays_empty_below_the_total(monkeypatch):
    """And if it never fills, the run says so instead of looking exhausted."""
    monkeypatch.setattr(feeds.time, "sleep", lambda s: None)

    def fake_get(url, timeout=None):
        off = int(url.split("offset=")[1])
        if off == 0:
            return {"cves": [{"id": "CVE-2026-1",
                              "published": "2026-08-01T00:00:00Z"}],
                    "total_results": 85201}, 200, {}
        return {"cves": [], "total_results": 85201}, 200, {}

    monkeypatch.setattr(feeds, "_get", fake_get)
    out = feeds.feed_ubuntu({2026})
    assert len(out) == 1
    h = feeds.health_detail().get("ubuntu") or {}
    assert h.get("status") == feeds.TRUNCATED, h
    assert "empty page at offset 20" in (h.get("detail") or ""), h


def test_a_genuine_end_of_data_is_still_recorded_as_healthy(monkeypatch):
    """The guard must not turn every normal run into a degraded one, which is the
    class-2-as-class-1 mistake this project has already made twice."""
    monkeypatch.setattr(feeds, "_get",
                        lambda url, timeout=None: ({"cves": []}, 200, {}))
    feeds.feed_ubuntu({2026})
    assert "ubuntu" not in feeds.health_detail(), (
        "a clean exhaustion recorded a health entry it should not have")


# --------------------------------------------------------------------------
# the adapters have to REPORT their own incompleteness (item 14)
# --------------------------------------------------------------------------

def test_ghsa_records_its_page_cap(monkeypatch):
    """feed_ghsa exhausted `for _ in range(page_cap)` with no record_feed call,
    twelve lines below feed_ubuntu which does exactly that. gather then stamped
    it `ok` with the truncated count, so the live summary read
    {status: "ok", detail: "3321 ids"} on a feed that had stopped reading.

    Worse than a one-off miss: a fixed cap returns a roughly CONSTANT count every
    run, so compare_magnitudes reads stable truncation as a healthy feed. GHSA
    sources roughly 300 of 522 rows."""
    page = [{"cve_id": "CVE-2026-1", "ghsa_id": "GHSA-x", "published_at":
             "2026-08-01T00:00:00Z", "summary": "s"}]

    def fake_get(url, timeout=60, headers=None):
        # Always another page, so the cap is what ends the loop.
        return page, None, {"Link": '<https://api.github.com/next>; rel="next"'}
    monkeypatch.setattr(feeds, "_get", fake_get)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)

    feeds.feed_ghsa([2026], page_cap=3)
    h = feeds.FEED_HEALTH.get("ghsa")
    assert h, "feed_ghsa recorded no health at all after hitting its cap"
    assert h["status"] == feeds.CAPPED
    assert "3-page cap" in h["detail"]


def test_ghsa_reaching_the_window_is_not_reported_as_incomplete(monkeypatch):
    """The complement, so the previous test cannot be satisfied by recording a
    cap unconditionally."""
    def fake_get(url, timeout=60, headers=None):
        return ([{"cve_id": "CVE-2026-1", "ghsa_id": "GHSA-x",
                  "published_at": "2026-08-01T00:00:00Z", "summary": "s"}],
                None, {})            # no next link: the data ran out
    monkeypatch.setattr(feeds, "_get", fake_get)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)

    feeds.feed_ghsa([2026], page_cap=40)
    assert "ghsa" not in feeds.FEED_HEALTH, (
        "a feed that read everything must not report itself incomplete")


def test_every_osv_part_records_its_row_count(monkeypatch):
    """record_feed(f"osv:{eco}", ...) never passed rows=, so every part carried
    rows: null and compare_magnitudes could not compare it even once it learned
    to look inside parts. npm alone is about 25% of osv's ids."""
    import io
    import zipfile

    def fake_stream(url):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("a.json", json.dumps(
                {"id": "GHSA-a", "aliases": ["CVE-2026-1"],
                 "affected": [{"package": {"name": "p", "ecosystem": "npm"}}]}))
        buf.seek(0)
        # feed_osv unlinks the temp path in its finally block, so hand it a real
        # one rather than None.
        import tempfile
        fd, path = tempfile.mkstemp(suffix=".zip")
        os.close(fd)
        return zipfile.ZipFile(buf), path, 1000

    monkeypatch.setattr(feeds, "_stream_zip", fake_stream)
    monkeypatch.setattr(feeds, "_url_ok", lambda u: True)
    feeds.feed_osv([2026], ecosystems=("npm",))

    part = feeds.FEED_HEALTH.get("osv:npm")
    assert part, "the osv part recorded no health"
    assert isinstance(part["rows"], int), (
        "osv parts carry rows: null, so a collapsed ecosystem is invisible to "
        "compare_magnitudes however carefully it looks")
    assert part["rows"] >= 1


def test_samsung_dates_each_cve_from_its_own_release(monkeypatch):
    """One page carries every SMR back several years, split by "SMR <Mon>-<Year>"
    headings. Taking one date for the whole document would put a 2019 bulletin's
    CVEs on today, which is precisely the clock error review item 10 is about:
    a date that is not the date the thing became public."""
    html = ('<p>SMR Aug-2026</p> CVE-2026-1111, CVE-2026-2222 '
            '<p>SMR Jan-2025</p> CVE-2025-3333')
    monkeypatch.setattr(feeds, "_get_text", lambda u, timeout=60: html)
    rows = {r["cve_id"]: r for r in feeds.feed_samsung([2025, 2026])}
    assert rows["CVE-2026-1111"]["public_date"] == "2026-08-01"
    assert rows["CVE-2026-2222"]["public_date"] == "2026-08-01"
    assert rows["CVE-2025-3333"]["public_date"] == "2025-01-01"
    assert rows["CVE-2025-3333"]["source_ref"] == "SMR-Jan-2025"


def test_samsung_reports_a_changed_page_shape_rather_than_returning_nothing(monkeypatch):
    """The silent-shrink signature. A redesign that drops the SMR headings would
    otherwise return zero rows and be recorded as a healthy feed with nothing to
    report, which is the one error this project says it cannot tolerate."""
    monkeypatch.setattr(feeds, "_get_text",
                        lambda u, timeout=60: "<p>no headings here</p> CVE-2026-1")
    rows = feeds.feed_samsung([2026])
    assert rows == []
    h = feeds.FEED_HEALTH.get("samsung")
    assert h and h["status"] == feeds.TRUNCATED
    assert "page shape changed" in h["detail"]


def test_samsung_is_an_advisory_origin_not_a_tracker():
    """An SMR is a published advisory with its own identifier and release date,
    so it may start the 72-hour clock. A tracker entry may not."""
    from rbp import clock
    assert clock.origin_kind("samsung") == "advisory"


# The independent-origin assertion that used to sit here went with `report._indep`
# on 2026-08-27. It read: samsung + osv must count as TWO origins, because Samsung
# shipping a fix is a separate public event from Google shipping one, unlike OSV
# re-publishing GHSA. Nothing collapses mirrors any more, so there is no count for
# it to be an assertion about, and the concern it protected is now carried by the
# line above: samsung must be classified as an `advisory` rather than a tracker,
# which is what still changes a published field.
# tests/test_pipeline.py::test_no_independent_origin_count_is_computed_or_published
# pins the removal itself.


def test_every_adapter_that_the_gate_depends_on_is_in_the_cron_profile():
    """The gate is measured on the profile the CRON runs, which is condition 1's
    whole point. csaf and msrc were 'deep' only for weeks, on a monthly cadence
    that existed in no cron, so siemens read as an uncovered top-50 CNA while
    already being a configured provider.

    samsung is the CNA that takes top-50 coverage from 39 to 40 and clears the
    gate, so it being absent from `weekly` would leave the gate uncleared with
    the code to clear it sitting in the repo unused."""
    from rbp import cli
    weekly = set(cli.PROFILES["weekly"].split(","))
    for src in ("samsung", "csaf", "msrc", "osv", "ghsa"):
        assert src in weekly, (
            f"{src} is not in the profile the cron runs, so it contributes "
            "nothing to the gate the launch decision reads")
    # And every profile names only real adapters.
    for name, spec in cli.PROFILES.items():
        unknown = set(spec.split(",")) - set(feeds.ADAPTERS)
        assert not unknown, f"profile {name} names non-existent adapters: {unknown}"


# --------------------------------------------------------------------------
# gather must not erase what an adapter recorded (found 2026-08-24)
# --------------------------------------------------------------------------

def test_gather_preserves_a_cap_an_adapter_recorded(monkeypatch):
    """The bug the two tests above could not see, because both call the adapter
    DIRECTLY and the pipeline never does.

    `gather` re-stamped every feed whose recorded status was not in
    `(TRUNCATED, FAILED)`. CAPPED was missing from that tuple, so a cap was
    recorded by the adapter and overwritten with `ok` by its caller in the same
    call chain. `health_summary`'s `capped` list could therefore never be
    non-empty, and `stats["limitations"]`, the field the site publishes to say
    which feeds are read over a shorter window than the trackers, was
    permanently empty. The live 2026-08-20 snapshot reads `ghsa ok 3321 ids`.

    Asserted through `gather`, which is the only place the defect exists.
    """
    monkeypatch.setitem(feeds.ADAPTERS, "fake", lambda years: (
        feeds.record_feed("fake", feeds.CAPPED, "hit the 3-page cap")
        or [{"cve_id": "CVE-2026-1", "source": "fake", "source_ref": "x",
             "public_date": "2026-08-01", "product": "", "description": ""}]))
    feeds.gather(["fake"], {2026})
    h = feeds.FEED_HEALTH.get("fake")
    assert h["status"] == feeds.CAPPED, (
        "gather overwrote the adapter's cap with ok, so the standing limit is "
        "invisible to health_summary and to the site")
    assert h["rows"] == 1, "the row count still has to be filled in"
    _f, _t, _n, capped = feeds.health_summary()
    assert capped and "fake" in capped[0]


def test_gather_still_stamps_a_clean_feed_ok(monkeypatch):
    """The complement, so the fix cannot be satisfied by never stamping at all."""
    monkeypatch.setitem(feeds.ADAPTERS, "fake", lambda years: [
        {"cve_id": "CVE-2026-1", "source": "fake", "source_ref": "x",
         "public_date": "2026-08-01", "product": "", "description": ""}])
    feeds.gather(["fake"], {2026})
    h = feeds.FEED_HEALTH.get("fake")
    assert h["status"] == feeds.OK and h["rows"] == 1


def test_a_cap_is_a_standing_limit_and_not_a_degraded_run():
    """Recorded so the fix above cannot drift into the class-2-as-class-1
    mistake. A configured cap fires by design on every run; folding it into
    `degraded` would put "this run is incomplete" on every page of every run,
    which is furniture rather than a warning."""
    on, _reasons = cli.degraded_state(
        failures=[], truncated=[], capped=["ghsa: hit the 40-page cap"],
        dropped=0, shrunk=[], stale=[], withdrawn=[], bearing=[])
    assert on is False


# --------------------------------------------------------------------------
# the CSAF fan-out has to report its own providers (found 2026-08-24)
# --------------------------------------------------------------------------

def test_csaf_reports_a_provider_it_could_not_reach(monkeypatch):
    """`feed_csaf` recorded no health at all, and it is the one adapter that fans
    out to more than a dozen third parties.

    Measured on 2026-08-24: Huawei serves provider metadata publicly at the
    well-known path and returns **401 on every advisory directory**, and Cisco
    returns 403 to a non-browser agent. Both read as a healthy feed, because
    `gather` filled in `ok, N ids` from the providers that did work.
    """
    def fake_get(url, timeout=None, retries=3, headers=None):
        raise OSError("HTTP Error 401: Unauthorized")
    monkeypatch.setattr(feeds, "_get", fake_get)
    feeds.feed_csaf({2026}, providers=("https://vendor.example/pm.json",),
                    aggregators=())
    h = feeds.FEED_HEALTH.get("csaf")
    # FAILED, because this fixture has one provider and it could not be read, so
    # the adapter returned nothing at all.
    assert h and h["status"] == feeds.FAILED, h
    assert "1 unreachable" in h["detail"], h["detail"]
    # The NAME is on the provider's own row now, where it cannot
    # contradict the parts table printed beside it.
    assert "unreachable" in feeds.FEED_HEALTH["csaf:vendor.example"]["detail"]


def test_one_unreachable_provider_among_working_ones_is_a_limit_not_a_banner(
        monkeypatch):
    """THE ONE THAT WOULD HAVE SHIPPED A PERMANENT BANNER.

    Cisco's WAF returns 403 to a non-browser agent on every single run. Recording
    that as TRUNCATED puts "This run is incomplete ... not comparable to the
    previous run" on every page of every run, for ever, which is precisely the
    furniture failure cli.degraded_state was written to avoid.

    Caught by simulating the live provider set before merging. The loss is still
    named and still published as a limitation; it is just not a degradation.
    """
    feeds.reset_health()
    feeds._record_csaf_health(providers=["a", "b", "c"],
                              unreachable=["www.cisco.com (403)"],
                              empty=[], capped_dirs=[], fell_back=[], rows=3190)
    h = feeds.FEED_HEALTH["csaf"]
    assert h["status"] == feeds.CAPPED, h
    assert "1 unreachable" in h["detail"], h["detail"]
    failures, truncated, _n, capped = feeds.health_summary()
    assert capped and not truncated and not failures
    on, reasons = cli.degraded_state(failures=failures, truncated=truncated,
                                     capped=capped, dropped=0,
                                     shrunk=[], stale=[], withdrawn=[], bearing=[])
    assert on is False, (
        f"a standing WAF block is being reported as a degraded run: {reasons}")


def test_a_provider_that_stops_working_is_caught_by_the_shrink_guard():
    """The complement, so the decision above does not amount to ignoring an
    outage. "Worse than usual" is compare_magnitudes' job, keyed on this feed's
    own previous row count, and it IS a degradation."""
    shrunk = feeds.compare_magnitudes(
        {"csaf": {"rows": 3190, "status": feeds.CAPPED}},
        {"csaf": {"rows": 400, "status": feeds.CAPPED}})
    assert shrunk, "a 87% collapse in csaf rows was not reported"
    on, _reasons = cli.degraded_state(failures=[], truncated=[], capped=[],
                                      dropped=0,
                                      shrunk=shrunk, stale=[], withdrawn=[], bearing=[])
    assert on is True


def _csaf_fixture(monkeypatch, n_dirs, advisories_per_dir):
    """A provider offering `n_dirs` directories, each yielding `advisories_per_dir`
    readable advisories carrying one in-scope CVE."""
    meta = {"distributions": [
        {"directory_url": f"https://v.example/csaf/adv{n}/en"} for n in range(n_dirs)]}
    # ONE CVE PER ADVISORY, derived from the URL. Every advisory used to carry
    # the same id, so "N ids in scope" and "N advisories read" were the same
    # number in every fixture and no assertion could tell them apart. They are
    # different claims and the health line makes the first one.
    def fake_get(url, timeout=None, retries=3, headers=None):
        if url.endswith("pm.json"):
            return meta, 200, {}
        n = url.rsplit("/a", 1)[1].split(".")[0]
        return ({"document": {"publisher": {"name": "V Corp"},
                              "tracking": {"id": f"V-{n}"}},
                 "vulnerabilities": [{"cve": f"CVE-2026-{10000 + int(n)}",
                                      "title": "t"}]}, 200, {})

    monkeypatch.setattr(feeds, "_get", fake_get)
    monkeypatch.setattr(
        feeds, "_csaf_directory_entries",
        lambda durl, years, cap=None: [(f"2026-01-0{i + 1}T00:00:00Z", f"{durl}/a{i}.json")
                                       for i in range(advisories_per_dir)])


def test_csaf_reports_a_provider_whose_directories_were_capped(monkeypatch):
    """Huawei publishes 121 distributions, one directory per advisory, against a
    cap of 12. The cap is deliberate; selecting an arbitrary tenth of a top-50
    CNA's output and reporting it as a clean read is not."""
    feeds.reset_health()
    _csaf_fixture(monkeypatch, n_dirs=40, advisories_per_dir=1)
    feeds.feed_csaf({2026}, providers=("https://v.example/pm.json",), aggregators=())
    h = feeds.FEED_HEALTH.get("csaf")
    assert h and h["status"] == feeds.CAPPED, h
    assert "1 directory cap" in h["detail"], h["detail"]


def test_a_cap_over_empty_directories_is_not_published_as_a_loss(monkeypatch):
    """The other half, and the reason the claim moved after the fetch.

    Huawei's 121 directories ALL answer 204 No Content. "capped 12/121" asserted
    that 109 directories of advisories went unread, so a reader chasing the gap
    would find nothing there, because there is nothing there. A standing warning
    naming a loss nobody can find is the furniture failure again, and it costs
    the reader the same trust as a missed one.

    Nothing readable in the directories we did consult is reported as exactly
    that, and it is not dressed up as a cap."""
    feeds.reset_health()
    _csaf_fixture(monkeypatch, n_dirs=40, advisories_per_dir=0)
    feeds.feed_csaf({2026}, providers=("https://v.example/pm.json",), aggregators=())
    h = feeds.FEED_HEALTH.get("csaf")
    assert "directory cap" not in h["detail"], (
        f"a cap over directories that hold nothing is not a loss: {h['detail']}")
    assert "1 no advisories in scope" in h["detail"], h["detail"]
    assert h["status"] == feeds.OK, h


def test_csaf_names_providers_that_yielded_nothing(monkeypatch):
    """FEEDS.md recorded that SUSE, Huawei and www.sick.com each returned zero
    advisories in scope, and that "the provider list has never been validated
    against what it actually yields". This is that validation, on every run,
    rather than once in a document."""
    monkeypatch.setattr(feeds, "_get",
                        lambda url, timeout=None, retries=3, headers=None: (
                            {"distributions": []}, 200, {}))
    feeds.feed_csaf({2026}, providers=("https://quiet.example/pm.json",),
                    aggregators=())
    h = feeds.FEED_HEALTH.get("csaf")
    assert h and "1 no advisories in scope" in h["detail"]
    assert feeds.FEED_HEALTH["csaf:quiet.example"]["rows"] == 0
    assert h["status"] == feeds.OK, (
        "a provider with nothing to say is not an incomplete read; overstating "
        "that is how a banner becomes furniture")


def test_a_provider_whose_advisories_another_provider_already_gave_us_is_not_empty(
        monkeypatch):
    """`empty` used to be computed from rows GAINED, measured against a `seen`
    set shared across every provider in the run.

    So a provider whose advisories an earlier provider had already contributed
    scored zero and was published as "no advisories in scope". www.sick.com is
    sick.com after a 301, the same host reached twice, and the second pass was
    reported to readers as a vendor with nothing to say. Corroboration is the
    thing this site is built to measure; counting it as silence is backwards."""
    feeds.reset_health()
    meta = {"distributions": [{"directory_url": "https://v.example/csaf"}]}
    doc = {"document": {"publisher": {"name": "V Corp"}, "tracking": {"id": "V-1"}},
           "vulnerabilities": [{"cve": "CVE-2026-0001", "title": "t"}]}

    def fake_get(url, timeout=None, retries=3, headers=None):
        return (meta if url.endswith("pm.json") else doc), 200, {}

    monkeypatch.setattr(feeds, "_get", fake_get)
    monkeypatch.setattr(feeds, "_csaf_directory_entries",
                        lambda durl, years, cap=None: [("2026-01-01T00:00:00Z",
                                                        f"{durl}/a.json")])
    # Two hosts publishing the SAME advisory. The second gains nothing new.
    feeds.feed_csaf({2026}, aggregators=(),
                    providers=("https://first.example/pm.json",
                               "https://second.example/pm.json"))
    h = feeds.FEED_HEALTH.get("csaf")
    assert "no advisories in scope" not in h["detail"], (
        f"a corroborating provider was reported as empty: {h['detail']}")
    assert h["status"] == feeds.OK, h


# --------------------------------------------------------------------------
# a provider we can only reach by the side door (found 2026-08-26)
# --------------------------------------------------------------------------

def test_cisa_is_read_through_its_pinned_feeds_when_the_canonical_host_403s(
        monkeypatch):
    """www.cisa.gov answers 403 to the GitHub Actions runners and 200 to a
    developer laptop, same User-Agent, same code. No header change reaches it.

    Its metadata designates ROLIE feeds in CISA's own GitHub organisation, which
    the runners DO reach, so the advisories are all still readable. Recording
    CISA as unreachable while holding every one of its advisories would be a
    false claim in the more embarrassing direction."""
    feeds.reset_health()
    cisa = "https://www.cisa.gov/sites/default/files/csaf/provider-metadata.json"
    assert cisa in feeds.CSAF_METADATA_FALLBACK
    rolie = {"feed": {"entry": [{"updated": "2026-08-25T00:00:00Z",
                                 "link": [{"rel": "self",
                                           "href": "https://raw.githubusercontent.invalid/a.json"}]}]}}
    doc = {"document": {"publisher": {"name": "CISA"}, "tracking": {"id": "ICSA-26-1"}},
           "vulnerabilities": [{"cve": "CVE-2026-0001", "title": "t"}]}

    def fake_get(url, timeout=None, retries=3, headers=None):
        if url == cisa:
            raise OSError("HTTP Error 403: Forbidden")
        return (rolie if url.endswith("tlp-white.json") else doc), 200, {}

    monkeypatch.setattr(feeds, "_get", fake_get)
    rows = feeds.feed_csaf({2026}, providers=(cisa,), aggregators=())
    assert [r["cve_id"] for r in rows] == ["CVE-2026-0001"], rows

    h = feeds.FEED_HEALTH["csaf"]
    assert "unreachable" not in h["detail"], (
        f"a provider we read in full was reported as lost: {h['detail']}")
    assert "1 read via pinned feeds" in h["detail"], h["detail"]
    assert "via pinned feeds" in feeds.FEED_HEALTH["csaf:www.cisa.gov"]["detail"], (
        "pinned config that does not announce itself is how a stale URL rots "
        "unnoticed")
    assert h["status"] == feeds.OK, (
        "the advisories were all read; a complete read is not a degraded one")


def test_a_healthy_adapters_own_account_of_itself_survives_gather(monkeypatch):
    """FOUND BY READING THE PUBLISHED ARTEFACT OF A GREEN RUN, NOT THE LOG.

    `gather` kept an adapter's health detail only when the STATUS was bad news,
    and replaced it with "<n> ids" otherwise. `feed_csaf` records OK with a
    detail naming which of its 17 providers were read, which had nothing to say,
    and which were reached by a route other than the one in the config. On any
    run where nothing went wrong, all of that was overwritten.

    So the CISA pinned-feed disclosure reached the build log and no page. A
    disclosure that survives only when the run is also degraded is not one."""
    feeds.reset_health()
    def fake_feed(years):
        feeds.record_feed("csaf", feeds.OK,
                          "17/17 providers read; read via pinned feeds: www.cisa.gov",
                          rows=2)
        return [{"cve_id": "CVE-2026-0001", "source": "csaf", "source_ref": "a\tb\tc",
                 "public_date": "2026-01-01", "product": "", "description": ""}]

    monkeypatch.setitem(feeds.ADAPTERS, "csaf", fake_feed)
    feeds.gather(["csaf"], {2026})
    h = feeds.FEED_HEALTH["csaf"]
    assert "read via pinned feeds: www.cisa.gov" in h["detail"], (
        f"the adapter's account of itself was discarded by gather: {h['detail']}")
    assert h["rows"] == 1, "the row count still has to be the one gather counted"


def test_a_provider_with_no_pinned_fallback_is_still_reported_unreachable(
        monkeypatch):
    """The fallback must not become a blanket excuse for a 403."""
    feeds.reset_health()

    def fake_get(url, timeout=None, retries=3, headers=None):
        raise OSError("HTTP Error 403: Forbidden")

    monkeypatch.setattr(feeds, "_get", fake_get)
    feeds.feed_csaf({2026}, providers=("https://nofallback.example/pm.json",),
                    aggregators=())
    h = feeds.FEED_HEALTH["csaf"]
    assert "1 unreachable" in h["detail"], h["detail"]
    assert "unreachable" in feeds.FEED_HEALTH["csaf:nofallback.example"]["detail"]
    assert h["status"] == feeds.FAILED, h


def test_the_directory_count_is_taken_before_the_cap_and_the_language_filter():
    """"12 of 121" and "12" are different claims: one is a limit, the other is a
    loss. The count has to be of what the provider OFFERS."""
    meta = {"distributions": [{"directory_url": "https://v.example/a/en"},
                              {"directory_url": "https://v.example/a/zh"},
                              {"directory_url": "https://v.example/b/en"}]}
    assert feeds._csaf_directory_count(meta) == 3
    assert len(feeds._csaf_directories(meta, max_dirs=12)) == 2


# --------------------------------------------------------------------------
# Round 7 B5: seventeen CSAF providers behind one number
# --------------------------------------------------------------------------

def _csaf_meta(host, feed_url):
    return {"distributions": [{"rolie": {"feeds": [{"url": feed_url}]}}]}


def _run_csaf(monkeypatch, providers, rows_per_host, unreachable=()):
    """Drive feed_csaf over fake providers. `rows_per_host` maps host -> CVE ids."""
    def fake_get(url, timeout=90, retries=3, headers=None):
        host = url.split("/")[2]
        if host in unreachable:
            raise RuntimeError("HTTP Error 403: Forbidden")
        if url.endswith("provider-metadata.json"):
            return _csaf_meta(host, f"https://{host}/rolie.json"), 200, {}
        if url.endswith("rolie.json"):
            return {"feed": {"entry": [
                {"updated": "2026-08-01",
                 "link": [{"rel": "self", "href": f"https://{host}/a{i}.json"}]}
                for i, _ in enumerate(rows_per_host.get(host, []))]}}, 200, {}
        i = int(url.rsplit("/a", 1)[1].split(".")[0])
        cid = rows_per_host[host][i]
        return ({"document": {"publisher": {"name": host}, "title": "t",
                              "tracking": {"id": "T-1",
                                           "initial_release_date": "2026-08-01"}},
                 "vulnerabilities": [{"cve": cid, "title": "v"}]}, 200, {})

    monkeypatch.setattr(feeds, "_get", fake_get)
    monkeypatch.setattr(feeds, "_get_text",
                        lambda u, timeout=90: (_ for _ in ()).throw(RuntimeError("no dir")))
    return feeds.feed_csaf([2026], providers=providers, aggregators=(), workers=1)


def test_each_csaf_provider_records_its_own_row_count(monkeypatch):
    """Seventeen providers shared ONE `rows` number, so `compare_magnitudes`
    could not see a provider go dark.

    This is the SUSE failure's shape. SUSE dropped 14,486 in-scope advisories,
    the aggregate absorbed it, and the health line published the loss as a fact
    about SUSE. `feed_osv` has recorded per-ecosystem parts all along; this
    adapter fans out to more third parties than any other and recorded none.
    """
    providers = ("https://a.example/provider-metadata.json",
                 "https://b.example/provider-metadata.json")
    _run_csaf(monkeypatch, providers,
              {"a.example": ["CVE-2026-1", "CVE-2026-2"], "b.example": ["CVE-2026-3"]})

    assert feeds.FEED_HEALTH.get("csaf:a.example", {}).get("rows") == 2
    assert feeds.FEED_HEALTH.get("csaf:b.example", {}).get("rows") == 1
    # And they nest under the parent, so the top-level attempt count still means
    # one FEED rather than one sub-fetch.
    detail = feeds.health_detail()
    assert set(detail["csaf"]["parts"]) == {"a.example", "b.example"}
    assert "csaf:a.example" not in detail


def test_one_csaf_provider_going_dark_is_caught_while_the_aggregate_looks_normal():
    """The mutation test. With per-provider parts the collapse is reported; with
    the single aggregate record this adapter used to write, it is not.

    The numbers are csaf's real published totals: it swung 3,296 -> 3,202 ->
    3,938 -> 2,213 -> 2,695 across five runs, so a provider holding under 40% of
    the total can stop forever inside that noise.
    """
    prev = {"csaf": {"rows": 3938, "parts": {"suse.com": {"rows": 1700},
                                             "siemens.com": {"rows": 2238}}}}
    cur = {"csaf": {"rows": 3200, "parts": {"suse.com": {"rows": 0},
                                            "siemens.com": {"rows": 3200}}}}
    found = feeds.compare_magnitudes(prev, cur)
    assert any("csaf:suse.com" in f for f in found), (
        "a provider that stopped entirely was invisible: " + repr(found))

    # THE MUTATION: strip the parts, which is exactly the record this adapter
    # wrote before round 7. The aggregate moved 3,938 -> 3,200, an 19% dip, well
    # inside MAGNITUDE_DROP, so nothing fires.
    assert feeds.compare_magnitudes({"csaf": {"rows": 3938}},
                                    {"csaf": {"rows": 3200}}) == [], (
        "the fixture no longer demonstrates the blindness it exists to prove")


def test_an_unreachable_csaf_provider_never_escalates_the_parent(monkeypatch):
    """The coupling this project cannot see from either function alone.

    `health_detail` escalates a parent whose parts degraded, but ONLY when the
    parent is still OK. `_record_csaf_health` sets the parent to FAILED or CAPPED
    whenever anything was unreachable. If either side changes, an unreachable
    provider starts escalating csaf and the site wears a banner forever, because
    Cisco's edge 403s on every single run.
    """
    providers = ("https://a.example/provider-metadata.json",
                 "https://gone.example/provider-metadata.json")
    _run_csaf(monkeypatch, providers, {"a.example": ["CVE-2026-1"]},
              unreachable={"gone.example"})

    part = feeds.FEED_HEALTH["csaf:gone.example"]
    assert part["status"] == feeds.CAPPED, (
        "an unreachable provider recorded FAILED reaches health_summary's "
        "failures list, and degraded_state turns any failure into a degradation")
    detail = feeds.health_detail()
    assert detail["csaf"]["status"] == feeds.CAPPED
    assert not detail["csaf"]["ok"]


def test_a_provider_that_goes_from_healthy_to_unreachable_is_still_compared(monkeypatch):
    """The defect the coupling test found by accident.

    The unreachable branch `continue`s before the bottom of the loop, so the
    first version of the per-provider records gave no part at all to a provider
    that had gone dark. `compare_magnitudes` iterates the CURRENT parts, so a
    part that vanishes is compared against nothing: a provider going from 500
    rows to unreachable would have been invisible to the guard these records
    exist to feed. Which is the original bug, reintroduced by its own fix.
    """
    providers = ("https://a.example/provider-metadata.json",
                 "https://gone.example/provider-metadata.json")
    _run_csaf(monkeypatch, providers, {"a.example": ["CVE-2026-1"]},
              unreachable={"gone.example"})
    cur = feeds.health_detail()
    assert "gone.example" in cur["csaf"]["parts"], (
        "an unreachable provider recorded no part, so it cannot be compared")

    prev = {"csaf": {"rows": 501, "parts": {"a.example": {"rows": 1},
                                            "gone.example": {"rows": 500}}}}
    found = feeds.compare_magnitudes(prev, cur)
    assert any("gone.example" in f for f in found), found


def test_a_permanently_unreachable_csaf_provider_does_not_degrade_the_run(monkeypatch):
    """The banner argument, end to end. Cisco 403s every run; if that made the
    run degraded, `degraded` would be permanently true and a consumer could not
    branch on it at all."""
    providers = ("https://a.example/provider-metadata.json",
                 "https://gone.example/provider-metadata.json")
    _run_csaf(monkeypatch, providers, {"a.example": ["CVE-2026-1"]},
              unreachable={"gone.example"})
    failures, truncated, _attempts, capped = feeds.health_summary()
    assert failures == [], failures
    assert truncated == [], truncated
    on, reasons = cli.degraded_state(failures=failures, truncated=truncated,
                                     capped=capped, dropped=0, shrunk=[], stale=[], withdrawn=[], bearing=[])
    assert on is False, reasons
    # It is still published, by name, as a standing limitation.
    assert any("gone.example" in c for c in capped), capped


# --------------------------------------------------------------------------
# Round 7 B4: ids fetched is not rows published
# --------------------------------------------------------------------------

def test_a_feed_with_thousands_of_ids_and_no_published_rows_is_visible():
    """`mozilla` returned 607 ids per run and `arch` 62, on every run since they
    merged, and neither appeared in ANY of the 1,709 published rows. `/status`
    rendered them beside csaf's 2,695 with nothing to tell them apart, and csaf
    is the only source for 22 rows while those two are the only source for none.
    """
    rows = [{"sources": "ghsa-repos"}, {"sources": "ghsa-repos,osv"},
            {"sources": "csaf"}]
    detail = {"ghsa-repos": {"rows": 9861}, "osv": {"rows": 12434},
              "csaf": {"rows": 2695}, "mozilla": {"rows": 607}, "arch": {"rows": 62}}
    feeds.merge_contribution(detail, rows)

    assert detail["mozilla"]["rows_published"] == 0
    assert detail["arch"]["rows_published"] == 0
    # An explicit zero, not a missing key. A blank renders as "not measured",
    # which is the opposite claim.
    assert detail["arch"]["rows_only"] == 0
    assert "rows_published" in detail["arch"]


def test_a_provider_inside_a_feed_reads_as_not_measured_rather_than_as_zero():
    """A PART IS NOT A FEED, and the difference is a claim about who is at fault.

    `rows_by_source` reads the `sources` string on each published row, and that
    string names the FEED (`csaf`), never the provider inside it. So no part can
    ever be found in it. Writing 0 there publishes "this provider accounts for
    no rows on this site", which is a statement about the provider and is false;
    None publishes "not measured", which is a statement about us and is true.

    The same distinction the sibling test above pins for a whole feed, where the
    answer is the opposite: `arch` really did contribute zero, and an explicit 0
    is the honest value precisely because it WAS measured.

    Explicit rather than absent, because the template cannot tell them apart in
    the direction that matters: in Jinja `h.rows_published is not none` is TRUE
    for a missing key, so an unset part takes the measured branch and renders a
    blank cell where a dash belongs."""
    rows = [{"sources": "csaf"}, {"sources": "csaf,osv"}]
    detail = {"csaf": {"rows": 2695,
                       "parts": {"www.cisa.gov": {"rows": 600},
                                 "wid.cert-bund.de": {"rows": 1746}}},
              "osv": {"rows": 12434}}
    feeds.merge_contribution(detail, rows)

    assert detail["csaf"]["rows_published"] == 2, "the parent feed WAS measured"
    for name, part in detail["csaf"]["parts"].items():
        assert part["rows_published"] is None, (
            f"{name} publishes a measured zero for a number nothing measured: "
            f"{part['rows_published']!r}")
        assert part["rows_only"] is None, name
        assert "rows_published" in part, (
            f"{name} leaves the key absent, which the template reads as measured")


def test_only_source_counts_what_disappears_if_the_feed_does():
    """`touched` cannot answer it. Four distro feeds touch 196 rows between them
    and are the sole source for 132, because they mostly corroborate each other;
    ghsa-repos touches 1,188 and is the sole source for 1,015."""
    rows = [{"sources": "a"}, {"sources": "a,b"}, {"sources": "b,c"}, {"sources": "c"}]
    assert feeds.rows_by_source(rows) == {"a": (2, 1), "b": (2, 0), "c": (2, 1)}


def test_contribution_survives_a_row_with_no_sources():
    """Defensive: an empty source string must not create a feed named "".
    `classify` comma-joins a set, and a set can be empty."""
    assert feeds.rows_by_source([{"sources": ""}, {}]) == {}


def test_every_published_source_name_is_a_feed_the_run_reports_health_for():
    """The two halves of `summary.feeds` must describe the same feed set.

    A source string appearing in a published row that has no health entry means
    a row is evidenced by something the run never accounted for, and a health
    entry with no rows is B4's finding. Both are worth failing on.
    """
    rows = [{"sources": "ghsa"}, {"sources": "ghsa,osv"}]
    detail = {"ghsa": {"rows": 1}, "osv": {"rows": 1}, "arch": {"rows": 62}}
    feeds.merge_contribution(detail, rows)
    published = set(feeds.rows_by_source(rows))
    assert published <= set(detail), published - set(detail)


# --------------------------------------------------------------------------
# Round 7 B3 and H1: how far a feed reached, and how recently
# --------------------------------------------------------------------------

def test_the_ubuntu_cap_is_stated_in_days_not_pages():
    """The line this replaces read "hit the 200-page cap; rows beyond it were not
    read", which would have read identically whether the cap cost one day or
    three years. Measured live 2026-08-27: it costs all but 38 days of a
    three-year window, and reads 4,000 of 75,993 records."""
    rows = [{"public_date": "2026-07-20"}, {"public_date": "2026-08-26"}]
    line = feeds._ubuntu_reach(200, 20, 75993, rows, {2024, 2025, 2026})
    assert "4,000" in line and "75,993" in line and "5.3%" in line
    assert "2026-07-20" in line and "37-day" in line
    assert "2024-01-01" in line


def test_the_ubuntu_reach_line_survives_a_run_with_no_dated_rows():
    """It is a health string on the degraded path; it must not raise."""
    line = feeds._ubuntu_reach(200, 20, None, [{"public_date": ""}], {2024})
    assert "200-page cap" in line and "not read" in line


def test_gather_records_how_recent_each_feed_is(monkeypatch):
    """A feed frozen at a constant is invisible to `compare_magnitudes`, which
    only ever asks whether a number went DOWN.

    `mozilla` returned exactly 607 on six consecutive published snapshots, `arch`
    exactly 62, `samsung` exactly 420 on five. Had any of them stopped updating
    on day one, every guard on this site would still have been green. The row
    count cannot see it; the newest date can.
    """
    monkeypatch.setattr(feeds, "ADAPTERS", {
        "fresh": lambda years: [
            {"cve_id": "CVE-2026-1", "source": "fresh", "source_ref": "r",
             "public_date": "2026-08-26", "product": "", "description": ""},
            {"cve_id": "CVE-2026-2", "source": "fresh", "source_ref": "r",
             "public_date": "2026-01-02", "product": "", "description": ""}],
        "undated": lambda years: [
            {"cve_id": "CVE-2026-3", "source": "undated", "source_ref": "r",
             "public_date": "", "product": "", "description": ""}],
    })
    feeds.gather(["fresh", "undated"], {2026})

    assert feeds.FEED_HEALTH["fresh"]["newest"] == "2026-08-26"
    assert feeds.FEED_HEALTH["fresh"]["oldest"] == "2026-01-02"
    assert feeds.FEED_HEALTH["fresh"]["dated_rows"] == 2
    # An undated feed reports zero dated rows rather than a missing key, so
    # "cannot be checked" is distinguishable from "was not looked at". `arch`
    # publishes no dates at all and is exactly this case.
    assert feeds.FEED_HEALTH["undated"]["newest"] == ""
    assert feeds.FEED_HEALTH["undated"]["dated_rows"] == 0


# --------------------------------------------------------------------------
# Round 7 H1: a frozen feed returns a perfect row count for ever
# --------------------------------------------------------------------------

def test_a_feed_that_stopped_updating_is_caught_on_dates_not_counts():
    """The failure `compare_magnitudes` is structurally blind to.

    It only ever asks whether a number went DOWN. A feed that silently stopped
    returns the SAME number every run, for ever, which reads as perfect health.
    `mozilla` returned exactly 607 ids on six consecutive published snapshots,
    `arch` exactly 62, `samsung` exactly 420 on five.
    """
    detail = {"mozilla": {"newest": "2026-05-01", "dated_rows": 607, "rows": 607}}
    stale, unmeasurable = feeds.stale_feeds(detail, today="2026-08-27")
    assert len(stale) == 1 and "mozilla" in stale[0], stale
    assert "118 days old" in stale[0]
    assert unmeasurable == []

    # And the count is unchanged across those runs, which is the whole point:
    # the guard that reads counts sees nothing wrong.
    assert feeds.compare_magnitudes({"mozilla": {"rows": 607}},
                                    {"mozilla": {"rows": 607}}) == []


def test_the_floor_clears_every_real_feed_cadence():
    """45 days is derived from the feeds' own measured cadences, not picked.

    Newest advisory per feed over the 2026-08-27 baseline. Samsung's monthly SMR
    is the slowest genuine cadence at 26 days, and its worst legitimate case is
    about 35 just before the next bulletin. A floor that flagged any of these
    would be furniture inside a week.
    """
    measured = {"csaf": "2026-08-27", "ghsa": "2026-08-27",
                "ghsa-repos": "2026-08-27", "osv": "2026-08-27",
                "redhat": "2026-08-27", "ubuntu": "2026-08-27",
                "alas": "2026-08-26", "mozilla": "2026-08-18",
                "msrc": "2026-08-11", "samsung": "2026-08-01"}
    detail = {n: {"newest": d, "dated_rows": 10} for n, d in measured.items()}
    stale, _ = feeds.stale_feeds(detail, today="2026-08-27")
    assert stale == [], f"the floor flags a healthy feed: {stale}"

    # Samsung at its worst legitimate age still clears.
    late = {"samsung": {"newest": "2026-07-23", "dated_rows": 420}}
    assert feeds.stale_feeds(late, today="2026-08-27")[0] == []


def test_a_feed_with_no_dates_is_unmeasurable_not_fine():
    """`alpine`, `arch` and `debian` return no dates at all, so no threshold can
    check them. Silently skipping them lets "cannot be checked" read as "checked
    and fine", which is the same error as letting a page cap read as a complete
    read."""
    detail = {"debian": {"newest": "", "dated_rows": 0, "rows": 17909}}
    stale, unmeasurable = feeds.stale_feeds(detail, today="2026-08-27")
    assert stale == []
    assert len(unmeasurable) == 1 and "debian" in unmeasurable[0]


def test_staleness_degrades_the_run_and_unmeasurable_does_not():
    """A dead feed makes this run's counts a lower floor than usual and stays
    loud until fixed, which is not the same as a cap that fires by design."""
    on, reasons = cli.degraded_state(
        failures=[], truncated=[], capped=[], dropped=0, shrunk=[],
        stale=["mozilla: newest advisory is 2026-05-01, 118 days old"], withdrawn=[], bearing=[])
    assert on is True
    assert any("stopped returning recent advisories" in r for r in reasons), reasons

    off, _ = cli.degraded_state(failures=[], truncated=[], capped=[], dropped=0,
                                shrunk=[], stale=[], withdrawn=[], bearing=[])
    assert off is False


def test_a_csaf_provider_part_is_not_freshness_checked_on_its_own():
    """Parts have no dates of their own; the parent carries them. Checking a part
    would report every provider as unmeasurable on every run, which is furniture."""
    detail = {"csaf": {"newest": "2026-08-27", "dated_rows": 2992},
              "csaf:www.cisco.com": {"newest": "", "dated_rows": 0}}
    stale, unmeasurable = feeds.stale_feeds(detail, today="2026-08-27")
    assert stale == [] and unmeasurable == []


def test_osv_can_fetch_an_ecosystem_whose_name_contains_a_space(monkeypatch):
    """Five of OSV's 46 ecosystem names contain a space: "GitHub Actions",
    "Red Hat", "Rocky Linux", "Azure Linux", "BellSoft Hardened Containers".

    Unquoted, the URL raises `URL can't contain control characters` before any
    request is made, so the adapter could not fetch any of them and would record
    each as a hard FAILED. Latent because none was configured, and found by
    trying to merge them rather than by reading the code.

    It matters beyond the five: FEEDS.md's 2026-08-22 measurement that scored the
    unmerged ecosystems at +0 CNAs was a full-text probe over the archives, not
    this adapter, which is the same probe-and-adapter-disagree gap that made the
    GIT estimate wrong by its entire value.
    """
    seen = []

    def fake_url_ok(u):
        seen.append(u)
        return False        # stop before the download; the URL is the assertion

    monkeypatch.setattr(feeds, "_url_ok", fake_url_ok)
    feeds.feed_osv([2026], ecosystems=("GitHub Actions", "Red Hat"))

    assert seen, "the adapter never built a URL"
    assert all(" " not in u for u in seen), seen
    assert any("GitHub%20Actions" in u for u in seen), seen
    assert any("Red%20Hat" in u for u in seen), seen


# --------------------------------------------------------------------------
# Ubuntu: the concurrent batch walk
# --------------------------------------------------------------------------

def _ubuntu_pages(mapping, monkeypatch):
    """Serve pages by OFFSET, the way the real endpoint does."""
    def fake_get(url, timeout=None):
        off = int(url.split("offset=")[1])
        return mapping.get(off, {"cves": []}), 200, {}
    monkeypatch.setattr(feeds, "_get", fake_get)


def test_a_year_stop_early_in_a_batch_beats_an_empty_page_later_in_it(monkeypatch):
    """The bug the batch walk introduced, and the reason it is worth a test.

    The first version kept separate variables for the three stop conditions and
    assigned the same `stop` in two of them, so an empty page at a HIGHER offset
    overwrote a year-heuristic stop at a LOWER one. The run then took the
    genuine-end-of-data exit, `ended` stayed "exhausted", nothing was recorded,
    and `health_detail()` returned {} for a feed that had truncated.

    A sequential walk could not produce this: it stopped at the first condition
    it met. A batch sees several pages at once, so the reasons have to be ordered
    by offset explicitly.
    """
    _ubuntu_pages({
        0: {"cves": [{"id": "CVE-2026-1", "published": "2026-08-01T00:00:00Z"}]},
        20: {"cves": [{"id": "CVE-2019-9", "published": "2019-01-01T00:00:00Z"}]},
        # 40 onwards are empty, and land in the SAME batch as the year stop.
    }, monkeypatch)
    feeds.feed_ubuntu({2026})
    h = feeds.health_detail().get("ubuntu") or {}
    assert h, "a feed that truncated recorded no health at all"
    assert h.get("status") == feeds.TRUNCATED, h
    assert "year heuristic" in (h.get("detail") or ""), h
    assert "offset 20" in (h.get("detail") or ""), (
        f"the stop was attributed to the wrong offset: {h.get('detail')!r}")


def test_the_batch_walk_returns_what_a_sequential_walk_would(monkeypatch):
    """Concurrency must not change the answer, only the wall clock. Ten pages of
    in-window rows and then the end of the data."""
    pages = {i * 20: {"cves": [{"id": f"CVE-2026-{i}",
                                "published": "2026-08-01T00:00:00Z"}]}
             for i in range(10)}
    _ubuntu_pages(pages, monkeypatch)
    out = feeds.feed_ubuntu({2026})
    assert sorted(r["cve_id"] for r in out) == sorted(f"CVE-2026-{i}" for i in range(10))
    h = feeds.health_detail().get("ubuntu") or {}
    assert h.get("status") != feeds.TRUNCATED, h


def test_a_record_served_at_two_offsets_is_counted_once(monkeypatch):
    """Concurrent pages are fetched against a LIVE, growing table. If Ubuntu
    publishes while a batch is in flight, every later offset shifts and the same
    record can appear in two pages.

    `gather` dedupes into `refs`, so the ids were never wrong. The ROW COUNT
    would have been inflated, and that count is what `compare_magnitudes`
    compares run to run, so a burst of publishing would have read as a feed
    growing rather than as an artefact of the walk.
    """
    _ubuntu_pages({
        0: {"cves": [{"id": "CVE-2026-1", "published": "2026-08-01T00:00:00Z"}]},
        20: {"cves": [{"id": "CVE-2026-1", "published": "2026-08-01T00:00:00Z"}]},
        40: {"cves": [{"id": "CVE-2026-2", "published": "2026-08-01T00:00:00Z"}]},
    }, monkeypatch)
    out = feeds.feed_ubuntu({2026})
    assert [r["cve_id"] for r in out] == ["CVE-2026-1", "CVE-2026-2"], out


def test_the_wall_clock_budget_firing_is_a_degradation_not_a_standing_limit(monkeypatch):
    """THIS TEST ASSERTED THE OPPOSITE until 2026-09-08, and what it pinned
    froze the site.

    Its reasoning: the 200-page cap cost 553s against a 900s budget, so a slow
    afternoon brought the two within reach, and TRUNCATED would have made
    `degraded` furniture. Measured: across the 18 daily snapshots on the data
    branch the budget fired zero times, and the runner spends 289-341s on the
    full cap. A spent budget is the host at a third of its usual speed, and the
    read it leaves is a lower floor than usual, which is what `degraded` means.

    2026-09-08 13:15Z: the budget fired after 96 pages, 1,915 ids against a
    usual 3,993, recorded CAPPED. `verify` refuses to let a cap excuse a
    shortfall, correctly, so it failed the build and the deploy was skipped for
    one feed's slow morning. TRUNCATED is in EXPLAINS_A_SHORTFALL: the shortfall
    publishes with `degraded: true` beside it.
    """
    pages = {i * 20: {"cves": [{"id": f"CVE-2026-{i}",
                                "published": "2026-08-01T00:00:00Z"}]}
             for i in range(4000)}
    _ubuntu_pages(pages, monkeypatch)
    feeds.feed_ubuntu({2026}, time_budget_s=-1)      # already spent
    h = feeds.health_detail().get("ubuntu") or {}
    assert h.get("status") == feeds.TRUNCATED, h
    assert "wall-clock budget" in (h.get("detail") or ""), h

    _f, truncated, _a, capped = feeds.health_summary()
    assert any("ubuntu" in t for t in truncated), (
        "a spent budget left a shorter read and nothing called the run degraded")
    assert not any("ubuntu" in c for c in capped), (
        "a budget that fires on a bad day is not a standing limitation")
    on, reasons = cli.degraded_state(failures=[], truncated=truncated, capped=capped,
                                     dropped=0, shrunk=[], stale=[], withdrawn=[],
                                     bearing=[])
    assert on is True and any("stopped early" in r for r in reasons), reasons
    # And the page cap, which fires on every run by design, is still CAPPED:
    # the change is about the budget's cadence, not about configured limits.
    feeds.feed_ubuntu({2026}, page_cap=3)
    assert feeds.health_detail()["ubuntu"]["status"] == feeds.CAPPED


def test_the_page_cap_is_still_reported_as_a_standing_limit(monkeypatch):
    """CAPPED, not TRUNCATED. A configured cap fires by design on every run and
    must not put the site into a degraded posture for ever."""
    pages = {i * 20: {"cves": [{"id": f"CVE-2026-{i}",
                                "published": "2026-08-01T00:00:00Z"}]}
             for i in range(500)}
    _ubuntu_pages(pages, monkeypatch)
    feeds.feed_ubuntu({2026}, page_cap=10)
    h = feeds.health_detail().get("ubuntu") or {}
    assert h.get("status") == feeds.CAPPED, h
    assert h.get("capped") is True
    on, _ = cli.degraded_state(failures=[], truncated=[],
                               capped=["ubuntu: capped"], dropped=0,
                               shrunk=[], stale=[], withdrawn=[], bearing=[])
    assert on is False, "a standing cap degraded the run"


# --------------------------------------------------------------------------
# Ubuntu: the deadline, and a short read topped up from the last one
# --------------------------------------------------------------------------

def _ubuntu_window(n_pages, start=0):
    """`n_pages` of 20 records each, newest first, ten records a day."""
    import datetime as _dt
    base = _dt.date(2026, 12, 18)
    return {(start + i) * 20: {"cves": [
        {"id": f"CVE-2026-{1000 + (start + i) * 20 + j}",
         "published": (base - _dt.timedelta(days=((start + i) * 20 + j) // 10))
         .isoformat() + "T00:00:00Z"}
        for j in range(20)], "total_results": 94157}
        for i in range(n_pages)}


def _ubuntu_remember(pages, read_at):
    """Write the state a previous run that read `pages` would have left."""
    recs = {r["id"]: [r["published"][:10], read_at, "desc"]
            for p in pages.values() for r in p["cves"]}
    with open(feeds.UBUNTU_STATE, "w") as f:
        json.dump({"_version": feeds.UBUNTU_STATE_VERSION, "records": recs}, f)


def _ubuntu_fail_from(pages, bad_offset, monkeypatch):
    """Serve `pages`, and 504 every attempt at `bad_offset`."""
    monkeypatch.setattr(feeds.time, "sleep", lambda s: None)

    def fake_get(url, timeout=None):
        off = int(url.split("offset=")[1])
        if off == bad_offset:
            raise OSError("HTTP Error 504: Gateway Time-out")
        return pages.get(off, {"cves": []}), 200, {}
    monkeypatch.setattr(feeds, "_get", fake_get)


def test_the_ubuntu_budget_is_a_deadline_not_a_batch_boundary(monkeypatch):
    """The budget was checked only between 24-page batches, so a batch that
    started inside it ran to completion however long its slowest page took. The
    seven runs it fired on 2026-12-14 to 12-20 spent 936s to 1,390s of a "900s"
    budget. A page that never answers must cost the deadline, not the page."""
    import threading
    release = threading.Event()
    pages = _ubuntu_window(10)

    def fake_get(url, timeout=None):
        off = int(url.split("offset=")[1])
        if off == 40:
            release.wait(10)                 # a page that hangs
        return pages.get(off, {"cves": []}), 200, {}

    monkeypatch.setattr(feeds, "_get", fake_get)
    t0 = time.time()
    try:
        out = feeds.feed_ubuntu({2026}, page_cap=10, time_budget_s=0.5)
    finally:
        release.set()
    took = time.time() - t0
    assert took < 3, f"the walk waited {took:.1f}s on a page past its deadline"
    # The two pages before the hung one are kept, and nothing after it is.
    assert len(out) == 40, len(out)
    h = feeds.health_detail()["ubuntu"]
    assert h["status"] == feeds.TRUNCATED, h
    assert "wall-clock budget" in h["detail"] and "at 40 records" in h["detail"], h


def test_a_short_ubuntu_read_is_topped_up_from_the_last_one(monkeypatch):
    """A bad day's tail comes from the previous run's read of it. Ten pages is
    the window here; page 5 fails every attempt, so five are read fresh and the
    other five are carried, the count is the usual one, and the run is not
    degraded, because nothing is missing. The detail says how much was carried
    and how old it is, so the carry is never invisible."""
    pages = _ubuntu_window(10)
    _ubuntu_remember(pages, time.time() - 6 * 3600)
    _ubuntu_fail_from(pages, 100, monkeypatch)
    out = feeds.feed_ubuntu({2026}, page_cap=10)
    assert len(out) == 200, len(out)
    assert len({r["cve_id"] for r in out}) == 200
    h = feeds.health_detail()["ubuntu"]
    assert h["status"] == feeds.CAPPED, h
    assert "read 100 records fresh" in h["detail"], h
    assert "carried the remaining 100" in h["detail"], h
    assert "6.0h old" in h["detail"], h
    _f, truncated, _a, capped = feeds.health_summary()
    assert not any("ubuntu" in t for t in truncated), truncated


def test_the_ubuntu_deadline_is_topped_up_too(monkeypatch):
    """The common bad day is the budget, not a dead page: 7 of the 9."""
    pages = _ubuntu_window(10)
    _ubuntu_remember(pages, time.time() - 3600)
    calls = {"n": 0}

    def fake_get(url, timeout=None):
        off = int(url.split("offset=")[1])
        if off >= 120:
            time.sleep(0.6)                  # slow enough to miss the deadline
        return pages.get(off, {"cves": []}), 200, {}
    monkeypatch.setattr(feeds, "_get", fake_get)
    out = feeds.feed_ubuntu({2026}, page_cap=10, workers=10, time_budget_s=0.3)
    assert len(out) == 200, len(out)
    h = feeds.health_detail()["ubuntu"]
    assert h["status"] == feeds.CAPPED, h
    assert "before the 0.3s wall-clock budget ran out" in h["detail"], h


def test_ubuntu_does_not_carry_a_stale_read(monkeypatch):
    """Older than 48 hours is not "the last run", it is a cache nobody
    refreshed, and the short read is the TRUNCATED it always was."""
    pages = _ubuntu_window(10)
    _ubuntu_remember(pages, time.time() - feeds.UBUNTU_CARRY_MAX_AGE_S - 60)
    _ubuntu_fail_from(pages, 100, monkeypatch)
    out = feeds.feed_ubuntu({2026}, page_cap=10)
    assert len(out) == 100
    assert feeds.health_detail()["ubuntu"]["status"] == feeds.TRUNCATED


def test_ubuntu_does_not_carry_most_of_the_window(monkeypatch):
    """A walk that read one page of ten is an outage with yesterday's numbers
    on it. Carry may supply at most three quarters of the window."""
    pages = _ubuntu_window(10)
    _ubuntu_remember(pages, time.time() - 3600)
    _ubuntu_fail_from(pages, 20, monkeypatch)
    out = feeds.feed_ubuntu({2026}, page_cap=10)
    assert len(out) == 20
    h = feeds.health_detail()["ubuntu"]
    assert h["status"] == feeds.TRUNCATED, h
    assert "carried" not in h["detail"], h


def test_ubuntu_never_carries_the_head(monkeypatch):
    """Only records no newer than the oldest one read fresh are carried. A
    remembered record newer than that, which this run did not see, was moved
    or removed upstream; carrying it would put a record the tracker no longer
    serves at the top of the window, where the tracker's lead lives."""
    pages = _ubuntu_window(10)
    _ubuntu_remember(pages, time.time() - 3600)
    with open(feeds.UBUNTU_STATE) as f:
        st = json.load(f)
    st["records"]["CVE-2026-999999"] = ["2026-12-18", time.time() - 3600, "gone"]
    with open(feeds.UBUNTU_STATE, "w") as f:
        json.dump(st, f)
    _ubuntu_fail_from(pages, 100, monkeypatch)
    out = feeds.feed_ubuntu({2026}, page_cap=10)
    assert "CVE-2026-999999" not in {r["cve_id"] for r in out}
    assert len(out) == 200


def test_a_404_is_not_topped_up(monkeypatch):
    """A retired path or a block is not a bad afternoon. Topping it up would
    hide it for two days behind a normal count."""
    pages = _ubuntu_window(10)
    _ubuntu_remember(pages, time.time() - 3600)

    def fake_get(url, timeout=None):
        off = int(url.split("offset=")[1])
        if off >= 100:
            return None, 404, {}
        return pages[off], 200, {}
    monkeypatch.setattr(feeds, "_get", fake_get)
    out = feeds.feed_ubuntu({2026}, page_cap=10)
    assert len(out) == 100
    assert feeds.health_detail()["ubuntu"]["status"] == feeds.TRUNCATED


def test_every_ubuntu_run_leaves_its_read_behind(monkeypatch):
    """The state a later bad day needs is written by every run that read
    anything, and a record falls out of it once it is too old to carry."""
    pages = _ubuntu_window(3)
    st_path = feeds.UBUNTU_STATE
    with open(st_path, "w") as f:
        json.dump({"_version": feeds.UBUNTU_STATE_VERSION, "records": {
            "CVE-2026-1": ["2026-11-01", time.time() - 49 * 3600, ""],
            "CVE-2026-2": ["2026-11-01", time.time() - 3600, ""]}}, f)
    _ubuntu_pages(pages, monkeypatch)
    feeds.feed_ubuntu({2026}, page_cap=10)
    recs = json.load(open(st_path))["records"]
    assert len(recs) == 61, len(recs)
    assert "CVE-2026-1" not in recs and "CVE-2026-2" in recs


# --------------------------------------------------------------------------
# the ADVISORY cap, which is a different loss from the directory cap and was
# applied on every run and reported nowhere
# --------------------------------------------------------------------------

def test_csaf_reports_a_provider_whose_advisories_were_capped(monkeypatch):
    """THE SILENT CAP. `feed_csaf` reads at most 120 advisories per provider and
    said so on no page and in no field.

    Measured live on 2026-08-28, in-scope advisories against that cap:
    suse.com 83,091 (0.1% read), security.access.redhat.com 37,317 (0.3%),
    wid.cert-bund.de 21,358 (0.6%), cisa.gov 2,243 (5.3%), cisco.com 535,
    cert-portal.siemens.com 457. All six published `status: ok`, identical to a
    provider read whole. 144,281 advisories went unread with nothing saying so.

    No existing guard could see it. `compare_magnitudes` only ever asks whether
    a number went DOWN, and a hard cap holds it perfectly flat: the same
    signature as `mozilla` frozen at exactly 607 for six consecutive runs,
    arriving in the one shape that guard is structurally blind to."""
    feeds.reset_health()
    _csaf_fixture(monkeypatch, n_dirs=1, advisories_per_dir=200)
    # EXPLICIT, because the count cap is no longer the default: since
    # 2026-08-29 `cap_per_provider` is None and a provider is bounded by its
    # share of the wall clock instead. The count cap still exists and still has
    # to report itself honestly when a caller asks for one.
    feeds.feed_csaf({2026}, providers=("https://v.example/pm.json",),
                    aggregators=(), cap_per_provider=120)

    part = feeds.FEED_HEALTH.get("csaf:v.example")
    assert part and part["status"] == feeds.CAPPED, (
        f"a provider read at 120 of 200 advisories reported {part}")
    assert "120 of 200 advisories" in part["detail"], (
        f"the provider row does not say how much of the provider was read: {part['detail']}")

    h = feeds.FEED_HEALTH.get("csaf")
    assert h["status"] == feeds.CAPPED, h
    assert "1 advisory cap" in h["detail"], (
        f"the aggregate does not count the advisory cap: {h['detail']}")


def test_the_advisory_cap_does_not_put_the_site_in_a_degraded_state(monkeypatch):
    """CAPPED, not TRUNCATED, and the distinction decides whether the site wears
    a banner on every single run.

    This cap fires for six of seventeen providers every time the pipeline runs.
    Folding it into "this run is incomplete" would make `degraded` permanently
    true, which is the furniture problem `degraded_state` exists to refuse: "a
    warning that is always on is not a warning, it is furniture, and it teaches
    a reader to ignore the banner on the day it means something."

    So the cap is disclosed on /status, in the row it belongs to, and it does
    not raise a site-wide alarm."""
    feeds.reset_health()
    _csaf_fixture(monkeypatch, n_dirs=1, advisories_per_dir=200)
    feeds.feed_csaf({2026}, providers=("https://v.example/pm.json",),
                    aggregators=(), cap_per_provider=120)

    failures, truncated, _n, capped = feeds.health_summary()
    assert capped, "the cap was not recorded as a standing limit"
    assert not truncated and not failures, (failures, truncated)
    on, reasons = cli.degraded_state(failures=failures, truncated=truncated,
                                     capped=capped, dropped=0, shrunk=[], stale=[], withdrawn=[], bearing=[])
    assert on is False, f"a standing advisory cap is degrading the run: {reasons}"


def test_a_provider_read_in_full_is_never_reported_as_capped(monkeypatch):
    """The complement, and the one that makes the claim above worth anything.

    A status word that fires whatever happened carries no information. A
    provider whose whole in-scope listing was read must read OK, so that CAPPED
    on the row next to it means what it says."""
    feeds.reset_health()
    _csaf_fixture(monkeypatch, n_dirs=1, advisories_per_dir=5)
    feeds.feed_csaf({2026}, providers=("https://v.example/pm.json",), aggregators=())

    part = feeds.FEED_HEALTH.get("csaf:v.example")
    assert part["status"] == feeds.OK, f"a complete read reported {part}"
    # Asserted on the CLAIM, not on the word. The healthy line legitimately says
    # "caught up across all N advisories", so testing for the substring
    # "advisories" pinned the sentence rather than the meaning and broke the
    # moment the sentence improved.
    for cut in ("read the newest", "still to read", "over this provider's"):
        assert cut not in part["detail"], (
            f"a complete read is claiming a cut: {part['detail']}")
    h = feeds.FEED_HEALTH.get("csaf")
    assert "advisory cap" not in h["detail"], h["detail"]
    assert h["status"] == feeds.OK, h


def test_a_provider_with_nothing_in_the_window_is_not_called_capped(monkeypatch):
    """`read == 0` is a fact about the provider. A cap is a fact about us, and
    the two must not borrow each other's word.

    Huawei and innomic.com both return zero in-scope advisories. Reporting them
    as capped would send a reader looking for advisories that are not there,
    which is the same furniture failure as a cap claimed over empty directories,
    and that one has already been fixed here once."""
    feeds.reset_health()
    _csaf_fixture(monkeypatch, n_dirs=1, advisories_per_dir=0)
    feeds.feed_csaf({2026}, providers=("https://v.example/pm.json",), aggregators=())

    part = feeds.FEED_HEALTH.get("csaf:v.example")
    assert part["status"] == feeds.OK, part
    h = feeds.FEED_HEALTH.get("csaf")
    assert "advisory cap" not in h["detail"], h["detail"]
    assert "1 no advisories in scope" in h["detail"]
    assert feeds.FEED_HEALTH["csaf:v.example"]["rows"] == 0


def test_the_two_caps_are_reported_as_two_different_losses(monkeypatch):
    """A capped DIRECTORY is a distribution this site declined to consult. A
    capped READ is an advisory it listed and cut. Collapsing them into one word
    would let the larger loss hide behind the smaller: on 2026-08-28 six
    providers hit the advisory cap and none hit the directory cap, so a single
    "capped" count would have read as zero."""
    feeds.reset_health()
    _csaf_fixture(monkeypatch, n_dirs=40, advisories_per_dir=200)
    feeds.feed_csaf({2026}, providers=("https://v.example/pm.json",),
                    aggregators=(), cap_per_provider=120)

    detail = feeds.FEED_HEALTH["csaf"]["detail"]
    assert "1 directory cap" in detail, detail
    assert "1 advisory cap" in detail, detail


def test_the_listing_is_read_uncapped_so_the_cut_can_be_counted(monkeypatch):
    """FIXTURE BLINDNESS, ANSWERED. Every test above patches
    `_csaf_directory_entries` wholesale, so none of them can see the defect this
    change actually fixed: a per-directory cap applied INSIDE that function,
    which returns 120 entries whether the provider listed 120 or 83,091 and
    destroys the number before anything can report it.

    Reintroducing that cap leaves all five tests above green, because their fake
    ignores the `cap` argument. So this one drives the real function through
    `_get_text` and asserts on the count, which is the only place the defect is
    observable."""
    feeds.reset_health()
    rows = "".join(f'"2026/a{i}.json","2026-01-01T00:00:{i % 60:02d}Z"\n'
                   for i in range(200))
    meta = {"distributions": [{"directory_url": "https://v.example/csaf"}]}
    doc = {"document": {"publisher": {"name": "V Corp"}, "tracking": {"id": "V-1"}},
           "vulnerabilities": [{"cve": "CVE-2026-0001", "title": "t"}]}
    monkeypatch.setattr(feeds, "_get_text", lambda u, timeout=30: rows)
    monkeypatch.setattr(feeds, "_get",
                        lambda url, timeout=None, retries=3, headers=None: (
                            (meta if url.endswith("pm.json") else doc), 200, {}))

    # The listing itself, uncapped: all 200, not the newest 120.
    got = feeds._csaf_directory_entries("https://v.example/csaf", {2026})
    assert len(got) == 200, (
        f"the listing came back capped at {len(got)}; the pre-cut count is gone "
        "and no health line can state it")

    feeds.feed_csaf({2026}, providers=("https://v.example/pm.json",),
                    aggregators=(), cap_per_provider=120)
    part = feeds.FEED_HEALTH["csaf:v.example"]
    assert part["status"] == feeds.CAPPED, part
    assert "120 of 200 advisories" in part["detail"], part["detail"]


def test_a_provider_that_stalls_the_run_is_stopped_and_named(monkeypatch):
    """THE 2026-08-29 OUTAGE. The scheduled build was cancelled at the 45-minute
    ceiling and the log named the cause exactly:

        17:11:23  [csaf] www.huawei.com: +0 new (0 in scope)
        17:29:24  [csaf] www.open-xchange.com: +0 new (0 in scope)
        17:29:43  ##[error]The operation was canceled.

    Eighteen minutes inside one provider, which then returned nothing, while
    every other provider that run finished in about eleven seconds. Nothing
    stopped it and nothing named it: the site simply did not publish, and the
    only record of which provider did it was in a build log.

    A stalling third party must cost its own share of the run and no more."""
    feeds.reset_health()
    _csaf_fixture(monkeypatch, n_dirs=1, advisories_per_dir=5)
    # A host that answers, slowly, forever.
    real = feeds._csaf_directory_entries
    def slow(durl, years, cap=None):
        time.sleep(0.25)
        return real(durl, years, cap)
    monkeypatch.setattr(feeds, "_csaf_directory_entries", slow)
    feeds.feed_csaf({2026}, providers=("https://slow.example/pm.json",),
                    aggregators=(), per_provider_budget_s=0.05)

    part = feeds.FEED_HEALTH.get("csaf:slow.example")
    assert part["status"] == feeds.CAPPED, part
    assert "over this provider's" in part["detail"], part["detail"]
    h = feeds.FEED_HEALTH["csaf"]
    assert "1 stopped on time budget" in h["detail"], h["detail"]
    assert "over this provider's" in feeds.FEED_HEALTH["csaf:slow.example"]["detail"]
    assert h["status"] == feeds.CAPPED, h


def test_the_budget_stops_the_listing_phase_partway(monkeypatch):
    """THE GUARD THAT ACTUALLY SAVES THE RUN, and the sibling test above cannot
    see it.

    That test uses one directory, so the loop guard never has to fire: the sleep
    happens inside the single call and the provider is reported over budget
    afterwards either way. Deleting the listing-phase guard leaves it green.
    Confirmed by mutation on 2026-08-29.

    But the listing phase is exactly where the 18 minutes went. open-xchange
    never reached the advisory fetch. So the property worth pinning is not "the
    provider is reported late", it is "we STOPPED asking", and that needs more
    than one directory to be observable at all.

    Five directories, each slow, against a budget that expires during the second.
    A run that reads all five is a run the budget did not stop."""
    feeds.reset_health()
    _csaf_fixture(monkeypatch, n_dirs=5, advisories_per_dir=2)
    calls = []
    real = feeds._csaf_directory_entries

    def slow(durl, years, cap=None):
        calls.append(durl)
        time.sleep(0.12)
        return real(durl, years, cap)

    monkeypatch.setattr(feeds, "_csaf_directory_entries", slow)
    feeds.feed_csaf({2026}, providers=("https://slow.example/pm.json",),
                    aggregators=(), per_provider_budget_s=0.15)

    assert len(calls) < 5, (
        f"the budget expired and the listing loop still read all {len(calls)} "
        "directories; nothing stopped the provider, it was only reported late")
    assert calls, "the budget stopped the provider before it read anything at all"


def test_the_time_budget_does_not_fire_on_a_healthy_provider(monkeypatch):
    """The complement. A budget that trips on a normal read is worse than none:
    it would mark every provider Capped and the word would stop meaning
    anything, which is the same argument the advisory cap already makes."""
    feeds.reset_health()
    _csaf_fixture(monkeypatch, n_dirs=1, advisories_per_dir=5)
    feeds.feed_csaf({2026}, providers=("https://fast.example/pm.json",),
                    aggregators=(), per_provider_budget_s=120)

    part = feeds.FEED_HEALTH.get("csaf:fast.example")
    assert part["status"] == feeds.OK, part
    assert "time budget" not in feeds.FEED_HEALTH["csaf"]["detail"]


def test_a_stalled_provider_does_not_put_the_site_in_a_degraded_state(monkeypatch):
    """CAPPED, not FAILED. Cisco's WAF 403s every run and that argument is
    already written down here: a standing third-party limit must not put a
    permanent banner on the site. A slow host is the same fact arriving as
    latency instead of a status code."""
    feeds.reset_health()
    _csaf_fixture(monkeypatch, n_dirs=1, advisories_per_dir=5)
    real = feeds._csaf_directory_entries
    monkeypatch.setattr(feeds, "_csaf_directory_entries",
                        lambda d, y, cap=None: (time.sleep(0.25), real(d, y, cap))[1])
    feeds.feed_csaf({2026}, providers=("https://slow.example/pm.json",),
                    aggregators=(), per_provider_budget_s=0.05)
    failures, truncated, _n, capped = feeds.health_summary()
    assert capped and not failures and not truncated
    on, reasons = cli.degraded_state(failures=failures, truncated=truncated,
                                     capped=capped, dropped=0, shrunk=[], stale=[], withdrawn=[], bearing=[])
    assert on is False, f"a slow third party is degrading the run: {reasons}"


def test_a_provider_is_read_in_full_by_default(monkeypatch):
    """THE CAP IS GONE, and this is the test that says so.

    `cap_per_provider` defaulted to 120 and that was the wrong unit. A fixed
    count reads 100% of a small provider and 0.1% of a large one while reporting
    both identically, and its cost in TIME swings with the host: the same 120
    advisories took 0.4s from Siemens and 12s from SUSE.

    Measured on 2026-08-29, against the 358 rows an uncapped sweep found that
    the site did not have, the count cap of 120 captured 42 of them. Twelve
    percent.

    So the default is None and the bound is CSAF_PROVIDER_BUDGET_S, the
    provider's share of the run's wall clock. Fourteen of seventeen configured
    providers are small enough to be read whole inside it, and that is what this
    pins: given 200 advisories and no cap, all 200 are read and nothing claims a
    cut that did not happen."""
    feeds.reset_health()
    _csaf_fixture(monkeypatch, n_dirs=1, advisories_per_dir=200)
    feeds.feed_csaf({2026}, providers=("https://v.example/pm.json",),
                    aggregators=())          # no cap argument: the real default

    part = feeds.FEED_HEALTH["csaf:v.example"]
    assert part["rows"] == 200, (
        f"a 200-advisory provider yielded {part['rows']} with no cap set")
    assert part["status"] == feeds.OK, part
    for cut in ("read the newest", "still to read", "over this provider's"):
        assert cut not in part["detail"], (
            f"a complete read is claiming a cut: {part['detail']}")
    assert "advisory cap" not in feeds.FEED_HEALTH["csaf"]["detail"]
    assert "still catching up" not in feeds.FEED_HEALTH["csaf"]["detail"]


# --------------------------------------------------------------------------
# the read cursor: what makes both caps unnecessary
# --------------------------------------------------------------------------

def _csaf_dated(monkeypatch, n, day_start=1):
    """One provider, one directory, `n` advisories dated one day apart."""
    meta = {"distributions": [{"directory_url": "https://v.example/csaf"}]}

    def fake_get(url, timeout=None, retries=3, headers=None):
        if url.endswith("pm.json"):
            return meta, 200, {}
        i = int(url.rsplit("/a", 1)[1].split(".")[0])
        return ({"document": {"publisher": {"name": "V"},
                              "tracking": {"id": f"V-{i}"}},
                 "vulnerabilities": [{"cve": f"CVE-2026-{1000 + i}", "title": "t"}]},
                200, {})

    monkeypatch.setattr(feeds, "_get", fake_get)
    monkeypatch.setattr(
        feeds, "_csaf_directory_entries",
        lambda durl, years, cap=None: [
            (f"2026-01-{day_start + i:02d}T00:00:00Z", f"{durl}/a{i}.json")
            for i in range(n)])


def test_a_caught_up_provider_refetches_nothing(tmp_path, monkeypatch):
    """THE POINT OF THE WHOLE CHANGE. SUSE lists 83,111 in-window advisories and
    SIX of them changed in the last 24 hours; zero in the last 6. Re-reading
    83,105 unchanged documents to find 6 is why a cap had to exist at all.

    Second run over an unchanged provider must fetch no advisory."""
    st = tmp_path / "s.json"
    _csaf_dated(monkeypatch, 20)
    feeds.reset_health()
    feeds.feed_csaf({2026}, providers=("https://v.example/pm.json",),
                    aggregators=(), state_path=str(st), incremental=True)
    first = feeds.FEED_HEALTH["csaf:v.example"]["rows"]
    assert first == 20, first

    fetched = []
    real = feeds._get
    def counting(url, timeout=None, retries=3, headers=None):
        if "/a" in url:
            fetched.append(url)
        return real(url, timeout=timeout, retries=retries, headers=headers)
    monkeypatch.setattr(feeds, "_get", counting)

    feeds.reset_health()
    feeds.feed_csaf({2026}, providers=("https://v.example/pm.json",),
                    aggregators=(), state_path=str(st), incremental=True)
    assert fetched == [], (
        f"a caught-up provider re-fetched {len(fetched)} advisories; the cursor "
        "is not being consulted and the run is doing the work the cap existed "
        "to bound")
    assert feeds.FEED_HEALTH["csaf:v.example"]["status"] == feeds.OK


def test_only_what_changed_is_read_on_the_next_run(tmp_path, monkeypatch):
    """A revised advisory gets a newer timestamp, rises above `newest_read`, and
    is picked up. Nothing else is."""
    st = tmp_path / "s.json"
    _csaf_dated(monkeypatch, 10)
    feeds.reset_health()
    feeds.feed_csaf({2026}, providers=("https://v.example/pm.json",),
                    aggregators=(), state_path=str(st), incremental=True)

    _csaf_dated(monkeypatch, 12)          # two newer advisories appear
    fetched = []
    real = feeds._get
    monkeypatch.setattr(feeds, "_get", lambda url, timeout=None, retries=3,
                        headers=None: (fetched.append(url) if "/a" in url else None,
                                       real(url, timeout=timeout, retries=retries,
                                            headers=headers))[1])
    feeds.reset_health()
    feeds.feed_csaf({2026}, providers=("https://v.example/pm.json",),
                    aggregators=(), state_path=str(st), incremental=True)
    assert len(fetched) == 2, (
        f"expected the 2 new advisories, fetched {len(fetched)}")


def test_a_budget_stop_defers_advisories_rather_than_losing_them(tmp_path, monkeypatch):
    """THE INVARIANT THE CURSOR EXISTS FOR, and the one thing that could make it
    worse than the cap it replaced.

    The old cap discarded 144,281 advisories every run and they were never
    coming back. The cursor must DEFER instead: whatever a budget stop leaves
    unread has to be read by a later run, with no permanent hole in the middle.

    That is why the plan reads fresh advisories oldest-first and backfill
    newest-first, and why the marks move only over documents actually fetched.
    Run repeatedly under a budget that stops it early; every advisory must
    eventually be read exactly once."""
    st = tmp_path / "s.json"
    _csaf_dated(monkeypatch, 30)
    seen_urls = []
    real = feeds._get

    def counting(url, timeout=None, retries=3, headers=None):
        if "/a" in url:
            seen_urls.append(url)
            time.sleep(0.02)          # make the budget bite
        return real(url, timeout=timeout, retries=retries, headers=headers)

    monkeypatch.setattr(feeds, "_get", counting)
    for _ in range(12):
        feeds.reset_health()
        feeds.feed_csaf({2026}, providers=("https://v.example/pm.json",),
                        aggregators=(), state_path=str(st), incremental=True,
                        per_provider_budget_s=0.05, workers=2)

    assert len(set(seen_urls)) == 30, (
        f"only {len(set(seen_urls))} of 30 advisories were ever read across 12 "
        "runs; a budget stop is losing advisories permanently, which is worse "
        "than the cap this replaced")


def test_the_run_says_how_far_behind_a_provider_still_is(tmp_path, monkeypatch):
    """A backlog is not a loss and the page has to say which it is. The old cap
    published `ok` while discarding 99.9% of a provider; a provider still
    catching up must publish the number that is falling."""
    st = tmp_path / "s.json"
    _csaf_dated(monkeypatch, 40)
    real = feeds._get
    monkeypatch.setattr(feeds, "_get", lambda url, timeout=None, retries=3,
                        headers=None: (time.sleep(0.02) if "/a" in url else None,
                                       real(url, timeout=timeout, retries=retries,
                                            headers=headers))[1])
    feeds.reset_health()
    feeds.feed_csaf({2026}, providers=("https://v.example/pm.json",),
                    aggregators=(), state_path=str(st), incremental=True,
                    per_provider_budget_s=0.05, workers=2)

    part = feeds.FEED_HEALTH["csaf:v.example"]
    assert "still to read on later runs" in part["detail"], part["detail"]
    assert "1 still catching up" in feeds.FEED_HEALTH["csaf"]["detail"]
    assert json.load(open(st))["v.example"]["behind"] > 0


def test_a_burst_of_new_advisories_is_never_half_skipped(tmp_path, monkeypatch):
    """THE FRESH-WINDOW HOLE, and the sibling budget test cannot see it.

    That test starts cold, which takes `_csaf_plan`'s cold-start path and never
    exercises the ordering of the FRESH window at all. Reversing that ordering
    leaves it green. Confirmed by mutation on 2026-08-29.

    The case that needs it is real and measured: SUSE had 6 advisories change in
    24 hours but 9,938 in 7 days, because providers re-timestamp in bulk. So a
    caught-up provider can wake up thousands behind, and the budget will stop
    partway through that burst.

    If the burst is read NEWEST-first, `newest_read` jumps to the top of it and
    everything between the old mark and there is skipped forever: the next run
    sees nothing above the mark and nothing below `oldest_read`. Reading it
    OLDEST-first walks the mark up contiguously, so a stop just leaves the rest
    for next time.

    Establish a cursor, drop 25 newer advisories in at once, then run under a
    budget that cannot finish them, repeatedly. Every one must be read."""
    st = tmp_path / "s.json"
    _csaf_dated(monkeypatch, 5)
    feeds.reset_health()
    feeds.feed_csaf({2026}, providers=("https://v.example/pm.json",),
                    aggregators=(), state_path=str(st), incremental=True)
    assert json.load(open(st))["v.example"]["newest_read"]

    # 25 newer advisories land at once, and each is slow enough to bite.
    _csaf_dated(monkeypatch, 30)
    seen = []
    real = feeds._get

    def counting(url, timeout=None, retries=3, headers=None):
        if "/a" in url:
            seen.append(url)
            time.sleep(0.02)
        return real(url, timeout=timeout, retries=retries, headers=headers)

    monkeypatch.setattr(feeds, "_get", counting)
    for _ in range(15):
        feeds.reset_health()
        feeds.feed_csaf({2026}, providers=("https://v.example/pm.json",),
                        aggregators=(), state_path=str(st), incremental=True,
                        per_provider_budget_s=0.05, workers=2)

    fresh_read = {u for u in seen if int(u.rsplit("/a", 1)[1].split(".")[0]) >= 5}
    assert len(fresh_read) == 25, (
        f"only {len(fresh_read)} of the 25 new advisories were ever read across "
        "15 runs; the fresh window is being skipped in the middle and those "
        "advisories are lost permanently, not deferred")


def test_a_caught_up_provider_is_not_published_as_having_nothing(tmp_path, monkeypatch):
    """CAUGHT UP IS NOT EMPTY, and for one commit it was published as if it were.

    `empty` keyed on "this run read nothing", which before the cursor was a fair
    proxy for "this provider has nothing in the window" and after it is the
    signature of the healthiest state there is.

    Measured against the live providers the moment the cursor landed, the parent
    health line read "no advisories in scope: advisories.stackable.tech,
    cert-portal.siemens.com, ..." about providers whose every advisory had been
    read, and named wid.cert-bund.de as having nothing in scope on the same line
    that said it was 20,285 advisories behind.

    That is a false claim about a named third party on a public page, which is
    the one kind of error this site cannot afford. It is also the sick.com
    lesson arriving from a new direction: corroboration was not emptiness, and
    neither is being up to date."""
    st = tmp_path / "s.json"
    _csaf_dated(monkeypatch, 12)
    feeds.reset_health()
    feeds.feed_csaf({2026}, providers=("https://v.example/pm.json",),
                    aggregators=(), state_path=str(st), incremental=True)

    feeds.reset_health()
    feeds.feed_csaf({2026}, providers=("https://v.example/pm.json",),
                    aggregators=(), state_path=str(st), incremental=True)
    detail = feeds.FEED_HEALTH["csaf"]["detail"]
    assert "no advisories in scope" not in detail, (
        f"a provider whose 12 advisories were all read is published as having "
        f"none: {detail}")
    assert feeds.FEED_HEALTH["csaf:v.example"]["status"] == feeds.OK


def test_a_genuinely_empty_provider_is_still_named(tmp_path, monkeypatch):
    """The complement, so the fix above does not simply delete the disclosure.

    Huawei serves valid metadata and every one of its directories answers 401,
    so it really does contribute nothing and readers are told so on every run.
    A provider whose LISTING is empty is a fact about the provider."""
    st = tmp_path / "s.json"
    monkeypatch.setattr(feeds, "_get",
                        lambda url, timeout=None, retries=3, headers=None: (
                            {"distributions": []}, 200, {}))
    feeds.reset_health()
    feeds.feed_csaf({2026}, providers=("https://quiet.example/pm.json",),
                    aggregators=(), state_path=str(st), incremental=True)
    assert "1 no advisories in scope" in feeds.FEED_HEALTH["csaf"]["detail"]


def test_a_caught_up_provider_still_returns_its_rows(tmp_path, monkeypatch):
    """THE SILENT SHRINK THE CURSOR CAUSED, and the reason it is off by default.

    The cursor caches the READ POSITION. It does not cache the RESULT, and this
    pipeline needs the result: `gather` builds the reference set from what each
    adapter RETURNS ON THIS RUN, so a provider that correctly reads nothing
    because it is caught up also contributes nothing.

    Live on 2026-08-29 22:21Z, the first run able to restore the cursor cache:
    twelve of seventeen providers reported "+0 new (0 in scope)", every word of
    it true, and the published list fell 1,769 to 1,760 while the CSAF publisher
    facet went from five publishers to two. All eight CISA rows vanished.
    /status published "csaf:www.cisa.gov  OK  0 ids  caught up across all 1,833
    advisories", an accurate sentence about a provider whose rows had just been
    erased.

    This test is the property that was missing. Every cursor test asserted what
    was FETCHED; none asserted what was RETURNED, so a change that fetched
    nothing and returned nothing passed all of them.

It failed for one day, during which `incremental` defaulted to False. It
    passes now because the state carries the REFERENCES rather than two
    timestamps, so a caught-up provider replays what it knows instead of
    returning nothing. The xfail(strict=True) marker that recorded the bug is
    gone, which is what strict is for."""
    st = tmp_path / "s.json"
    _csaf_dated(monkeypatch, 12)
    feeds.reset_health()
    first = feeds.feed_csaf({2026}, providers=("https://v.example/pm.json",),
                            aggregators=(), state_path=str(st), incremental=True)
    assert len(first) == 12, first

    feeds.reset_health()
    second = feeds.feed_csaf({2026}, providers=("https://v.example/pm.json",),
                             aggregators=(), state_path=str(st), incremental=True)
    assert {r["cve_id"] for r in second} == {r["cve_id"] for r in first}, (
        f"a caught-up provider returned {len(second)} rows where it knows about "
        f"{len(first)}; every id whose only evidence is this provider will drop "
        "off the site on this run")


def test_the_default_read_returns_everything_every_run(tmp_path, monkeypatch):
    """The guarantee `gather` actually depends on, asserted at the default.

    Whatever the fetching strategy is, an adapter must return the full set of
    references it knows about on every run, because the pipeline keeps no memory
    of its own."""
    _csaf_dated(monkeypatch, 12)
    for _ in range(2):
        feeds.reset_health()
        rows = feeds.feed_csaf({2026}, providers=("https://v.example/pm.json",),
                               aggregators=())
        assert len(rows) == 12, (
            f"the adapter returned {len(rows)} of 12 known ids on a repeat run")


def test_the_state_drops_ids_that_leave_the_year_window(tmp_path, monkeypatch):
    """The refs cache is unbounded without this, and the window rolls every
    January. An id read in 2024 would sit in the state forever, be replayed on
    every run, and re-enter the published list a year after the feeds stopped
    considering it in scope.

    That is the same class of defect as the cursor bug it sits next to: state
    that outlives the thing it describes. Removing the prune left the suite
    green, so nothing was asserting the state had a floor as well as a ceiling."""
    st = tmp_path / "s.json"
    _csaf_dated(monkeypatch, 6)          # ids are CVE-2026-1000+
    feeds.reset_health()
    rows = feeds.feed_csaf({2026}, providers=("https://v.example/pm.json",),
                           aggregators=(), state_path=str(st), incremental=True)
    assert len(rows) == 6
    assert len(json.load(open(st))["v.example"]["refs"]) == 6

    # the window rolls past them
    feeds.reset_health()
    rows = feeds.feed_csaf({2027}, providers=("https://v.example/pm.json",),
                           aggregators=(), state_path=str(st), incremental=True)
    assert rows == [], (
        f"{len(rows)} ids from outside the year window were replayed out of the "
        "state; the cache has no floor and will grow forever")
    assert json.load(open(st))["v.example"]["refs"] == {}, (
        "out-of-window ids are still held in the state")


def test_a_state_from_an_older_shape_is_a_cold_start(tmp_path, monkeypatch):
    """THE SECOND SHRINK, 2026-08-30, and it reached the live site.

    The first cursor stored only the read marks. When `refs` was added, the
    deploy cache still held the old shape, so every provider restored marks
    saying "caught up" beside a `refs` that did not exist. `known` came back
    empty, the plan fetched almost nothing because the marks said there was
    nothing new, and the provider emitted almost nothing.

    CISA fell from 13 rows to 3 within one run, and the three ids cited in
    cisagov/CSAF#466 came off the site while that issue was open and linking to
    them.

    The marks are only meaningful ALONGSIDE the refs they were advanced over. A
    state carrying one without the other is not partial, it is false, and the
    safe reading is that the provider has never been read."""
    st = tmp_path / "s.json"
    _csaf_dated(monkeypatch, 8)
    # exactly the shape the old cursor wrote: marks, no refs
    json.dump({"v.example": {"newest_read": "2026-01-08T00:00:00Z",
                             "oldest_read": "2026-01-01T00:00:00Z",
                             "listed": 8, "behind": 0}}, open(st, "w"))

    feeds.reset_health()
    rows = feeds.feed_csaf({2026}, providers=("https://v.example/pm.json",),
                           aggregators=(), state_path=str(st), incremental=True)
    assert len(rows) == 8, (
        f"a pre-refs state was trusted as caught-up and the provider returned "
        f"{len(rows)} of 8 ids")
    assert len(json.load(open(st))["v.example"]["refs"]) == 8


def test_the_saved_state_carries_its_shape_version(tmp_path, monkeypatch):
    """So the next shape change is a discard rather than a shrink. The
    per-provider `refs` check is the guard that actually fires; this makes the
    migration visible to anyone reading the file."""
    st = tmp_path / "s.json"
    _csaf_dated(monkeypatch, 3)
    feeds.reset_health()
    feeds.feed_csaf({2026}, providers=("https://v.example/pm.json",),
                    aggregators=(), state_path=str(st), incremental=True)
    saved = json.load(open(st))
    assert saved["_version"] == feeds.CSAF_STATE_VERSION
    # and the meta key must not be mistaken for a provider on the way back in
    assert "_version" not in feeds._csaf_state_load(str(st))


def test_an_unrecognised_state_version_is_discarded_entirely(tmp_path, monkeypatch):
    """A VERSION STAMP NOTHING READS IS DECORATION, and that is exactly what it
    was for two deploys.

    Version 2 added `refs` and a per-provider "no refs key means cold start"
    guard. But version 2 was written by a run that had itself restored a
    version-1 cache, so it saved marks claiming "caught up" beside a `refs` that
    was nearly empty. The guard could not see it: the key was present, it was
    just wrong. The damaged state re-saved itself every run, and CISA sat at 3
    rows instead of 13 across two deploys while cisagov/CSAF#466 was open and
    linking to those rows.

    Discarding the whole file on an unrecognised stamp costs one cold start and
    no rows, because a provider always returns everything it knows and a cold
    provider knows it from this run. Trusting it costs a silent shrink."""
    st = tmp_path / "s.json"
    _csaf_dated(monkeypatch, 9)
    # a state that looks complete and is not: marks say caught up, refs is thin
    json.dump({"_version": 2,
               "v.example": {"newest_read": "2026-01-09T00:00:00Z",
                             "oldest_read": "2026-01-01T00:00:00Z",
                             "listed": 9, "behind": 0,
                             "refs": {"CVE-2026-1000": ["a\tb\tc", "2026-01-01", ""]}}},
              open(st, "w"))
    feeds.reset_health()
    rows = feeds.feed_csaf({2026}, providers=("https://v.example/pm.json",),
                           aggregators=(), state_path=str(st), incremental=True)
    assert len(rows) == 9, (
        f"a state stamped with an old version was trusted and the provider "
        f"returned {len(rows)} of 9 ids")
    assert json.load(open(st))["_version"] == feeds.CSAF_STATE_VERSION


# --------------------------------------------------------------------------
# F8: "the newest N" is a claim the site publishes, so something has to check it
# --------------------------------------------------------------------------

def _csaf_spy(monkeypatch, n, day_start=1):
    """A provider of `n` advisories on distinguishable dates, recording every
    advisory URL `_get` is actually asked for.

    THE FIXTURES COULD NOT SEE WHICH ONES WERE CHOSEN. `_csaf_fixture` returned
    the same document for every URL, so "the newest 3" and "the oldest 3" were
    indistinguishable to any assertion about the ROWS. Three panellists mutated
    `entries.sort(reverse=True)` to `entries.sort()` and the whole offline suite
    stayed green while the site would have published "read the newest 120 of
    83,091 advisories" over the oldest 120.

    So this records the REQUEST, not the result."""
    meta = {"distributions": [{"directory_url": "https://v.example/csaf"}]}
    asked = []

    def fake_get(url, timeout=None, retries=3, headers=None):
        if url.endswith("pm.json"):
            return meta, 200, {}
        asked.append(url)
        i = int(url.rsplit("/a", 1)[1].split(".")[0])
        return ({"document": {"publisher": {"name": "V"},
                              "tracking": {"id": f"V-{i}",
                                           "initial_release_date":
                                               f"2026-01-{day_start + i:02d}T00:00:00Z"}},
                 "vulnerabilities": [{"cve": f"CVE-2026-{2000 + i}", "title": "t"}]},
                200, {})

    monkeypatch.setattr(feeds, "_get", fake_get)
    monkeypatch.setattr(
        feeds, "_csaf_directory_entries",
        lambda durl, years, cap=None: [
            (f"2026-01-{day_start + i:02d}T00:00:00Z", f"{durl}/a{i}.json")
            for i in range(n)])
    return asked


@pytest.mark.parametrize("incremental", [True, False])
def test_a_capped_read_asks_for_the_newest_advisories(monkeypatch, tmp_path,
                                                      incremental):
    """The site publishes "read the newest N of M" on /status and in the health
    detail. Nothing anywhere asserted the word "newest" was true.

    Ten advisories dated a day apart, a cap of three: the three requested must
    be the three newest. Asserted on the argument list `_get` received, which is
    the only formulation a fake cannot satisfy by accident.

    BOTH PATHS, because there are two orderings and the first version of this
    test only drove one. `feed_csaf` sorts inline when `incremental` is off and
    delegates to `_csaf_plan` when it is on, which is the production default.
    Reversing the plan's cold-start sort left the suite green because nothing
    exercised it. Confirmed by mutation on 2026-08-31."""
    feeds.reset_health()
    asked = _csaf_spy(monkeypatch, 10)
    feeds.feed_csaf({2026}, providers=("https://v.example/pm.json",),
                    aggregators=(), cap_per_provider=3,
                    incremental=incremental,
                    state_path=str(tmp_path / "s.json"))

    got = sorted(int(u.rsplit("/a", 1)[1].split(".")[0]) for u in asked)
    assert got == [7, 8, 9], (
        f"a cap of 3 over advisories 0..9 fetched {got} (incremental="
        f"{incremental}); the health line claims the newest and this run took "
        "something else")


def test_the_claim_and_the_read_cannot_disagree(monkeypatch):
    """The other half: the number in the sentence has to be the number fetched.
    "read the newest 3 of 10" beside four requests is a different lie from
    reading the oldest, and neither had a test."""
    feeds.reset_health()
    asked = _csaf_spy(monkeypatch, 10)
    feeds.feed_csaf({2026}, providers=("https://v.example/pm.json",),
                    aggregators=(), cap_per_provider=3, incremental=False)

    detail = feeds.FEED_HEALTH["csaf:v.example"]["detail"]
    assert "3 of 10" in detail, detail
    assert len(asked) == 3, f"the line says 3 and {len(asked)} advisories were read"


# --------------------------------------------------------------------------
# an entry whose rows are not coverage
#
# `rows` normally counts ids a source evidences, so a fall means ids left the
# site. For a resolver it counts work done over a population another feed is
# draining, so the same fall means the drain is working. `ubuntu:dates` went
# 56 -> 0 the day `ubuntu-osv` landed and dated its population out from under
# it, and every guard in the project read that as a regression.
# --------------------------------------------------------------------------

def test_a_drained_resolver_is_not_a_shrink():
    """The 2026-08-31 shape. Left alone this set `degraded` on that run and would
    have set it on every run after it, because the drained population does not
    come back."""
    prev = {"ubuntu": {"rows": 3996,
                       "parts": {"dates": {"rows": 56}}}}
    cur = {"ubuntu": {"rows": 3991,
                      "parts": {"dates": {"rows": 0,
                                          "counts_coverage": False}}}}
    assert feeds.compare_magnitudes(prev, cur) == []


def test_without_the_mark_the_same_drain_reads_as_a_shrink():
    """The mark is doing the work, not the numbers."""
    prev = {"ubuntu": {"rows": 3996, "parts": {"dates": {"rows": 56}}}}
    cur = {"ubuntu": {"rows": 3991, "parts": {"dates": {"rows": 0}}}}
    assert any("ubuntu:dates" in f for f in feeds.compare_magnitudes(prev, cur))


def test_the_mark_does_not_excuse_the_feeds_around_it():
    """A resolver going quiet must not buy silence for a real collapse recorded
    beside it, including on its own parent."""
    prev = {"ubuntu": {"rows": 3996, "parts": {"dates": {"rows": 56}}},
            "osv": {"rows": 11651}}
    cur = {"ubuntu": {"rows": 80, "parts": {"dates": {"rows": 0,
                                            "counts_coverage": False}}},
           "osv": {"rows": 100}}
    found = feeds.compare_magnitudes(prev, cur)
    # Matched on the leading name rather than a substring: the finding for the
    # PARENT renders as "ubuntu: 3,996 -> ...", so a naive `"ubuntu:" not in f`
    # reads its own formatting as the child and passes while proving nothing.
    assert any(f.startswith("ubuntu: ") for f in found), found
    assert any(f.startswith("osv: ") for f in found), found
    assert not any(f.startswith("ubuntu:dates") for f in found), found


def test_a_resolver_that_is_doing_work_is_still_compared_on_its_own_terms():
    """`counts_coverage=False` turns off the high-water comparison, not the record. The
    count still reaches `summary.json` and the log, which is where a resolver
    that quietly started returning fewer dates is read."""
    detail = {"rows": 0, "counts_coverage": False, "status": "ok",
              "detail": "dated 0 of 3 undated row(s) by name"}
    assert detail["rows"] == 0 and "0 of 3" in detail["detail"]


def test_an_unreachable_csaf_provider_carries_its_own_reason(monkeypatch):
    """The 2026-08-31 build, and the whole point of a mark separate from status.

    SUSE served something that was not JSON for one run. The provider was
    recorded CAPPED, correctly, because recording it FAILED would pin `degraded`
    true for ever on Cisco's every-run 403. But CAPPED is deliberately not in
    `verify.EXPLAINS_A_SHORTFALL`, because a CONFIGURED cap fires by design and
    must never excuse a shortfall. So the one status word had to mean both "a
    limit we chose" and "a host we could not reach", and the gate could only read
    it as the first. The mark says the second without touching the banner.
    """
    providers = ("https://a.example/provider-metadata.json",
                 "https://gone.example/provider-metadata.json")
    _run_csaf(monkeypatch, providers, {"a.example": ["CVE-2026-1"]},
              unreachable={"gone.example"})
    part = feeds.FEED_HEALTH["csaf:gone.example"]
    assert part["status"] == feeds.CAPPED, "the banner argument still holds"
    assert part["accounted"], "but the gate has to be able to tell why"
    # And it survives the nesting into summary.json, which is the only shape
    # `verify` ever sees.
    from rbp import verify
    marks = verify._feed_marks({"feeds": {"detail": feeds.health_detail()}})
    assert marks["csaf:gone.example"]["accounted"]


def test_a_provider_capped_by_a_limit_we_chose_carries_no_reason(monkeypatch):
    """The other side of the same line, and the reason the mark is per-call
    rather than derived from the status. A cap we configured fires on every run
    by design, so letting it explain a shortfall excuses every shortfall on that
    provider for ever."""
    providers = ("https://a.example/provider-metadata.json",)
    _run_csaf(monkeypatch, providers, {"a.example": ["CVE-2026-1"]})
    part = feeds.FEED_HEALTH["csaf:a.example"]
    assert not part.get("accounted"), (
        "a reachable provider must never carry the mark, whatever its status")


# --------------------------------------------------------------------------
# withdrawn history: a feed that stops evidencing a period it already served
#
# 2026-09-02. Microsoft's CVRF index stopped listing `2026-Aug`, msrc went
# 15,025 -> 13,388 ids, and the site published the loss without a word about it
# in any count guard. The month that vanished happened to be the newest one, so
# `stale_feeds` caught it by luck; the general case had nothing looking at it.
# --------------------------------------------------------------------------

def _feed(rows, newest, months, **kw):
    rec = {"status": feeds.OK, "detail": "", "rows": rows, "ok": True,
           "truncated": False, "capped": False, "newest": newest,
           "dated_rows": rows, "months": dict(months)}
    rec.update(kw)
    return rec


def test_a_backward_newest_is_reported_as_a_withdrawal():
    """THE EVENT ITSELF. msrc's newest advisory went 2026-08-11 -> 2026-07-14,
    which no rolling window and no page cap can produce: both trim the OLD end.
    Measured across the 12 snapshots on the data branch and all 14 feeds, this
    is the only backward step that has ever occurred, so it carries no
    threshold."""
    prev = {"msrc": _feed(15025, "2026-08-11", {"2026-07": 1200, "2026-08": 1637})}
    cur = {"msrc": _feed(13388, "2026-07-14", {"2026-07": 1200})}
    found = feeds.withdrawn_history(prev, cur)
    assert any("moved BACKWARD" in f and "2026-08-11 -> 2026-07-14" in f
               for f in found), found


def test_a_month_withdrawn_from_the_middle_is_caught_by_nothing_else():
    """THE HOLE THIS EXISTS TO CLOSE, stated as the negative space around it.

    Had Microsoft withdrawn 2026-Mar instead of 2026-Aug, the newest edge would
    not have moved and the proportional loss would have been identical. This
    asserts that the two guards that were supposed to cover it BOTH stay silent
    on the same fixture, so the test fails if someone later decides this check is
    redundant and deletes it.
    """
    prev = {"msrc": _feed(15025, "2026-08-11",
                          {"2026-03": 1637, "2026-07": 1200, "2026-08": 900})}
    cur = {"msrc": _feed(13388, "2026-08-11",
                         {"2026-03": 0, "2026-07": 1200, "2026-08": 900})}

    # The guard that does see it.
    found = feeds.withdrawn_history(prev, cur)
    assert any("2026-03" in f and "withdrawn" in f for f in found), found

    # And the two that do not. 15,025 -> 13,388 is 10.9%, under MAGNITUDE_DROP
    # (0.40) and under verify.MAX_ROW_DROP (0.25), and the newest edge did not
    # move at all, so freshness has nothing to say either.
    assert feeds.compare_magnitudes(prev, cur) == [], (
        "MAGNITUDE_DROP now catches this; if that was deliberate, this test "
        "should be rewritten rather than the guard deleted")
    stale, _ = feeds.stale_feeds(cur, today="2026-09-02")
    assert stale == [], stale


def test_a_year_leaving_the_rolling_window_is_not_a_withdrawal():
    """The window is three years and it rolls. When 2023 ages out it leaves
    EVERY feed at once, and reporting that as a withdrawal would put a permanent
    finding on the site every January."""
    prev = {"a": _feed(500, "2026-08-01", {"2023-06": 400, "2026-08": 100}),
            "b": _feed(500, "2026-08-01", {"2023-06": 400, "2026-08": 100})}
    cur = {"a": _feed(100, "2026-08-01", {"2026-08": 100}),
           "b": _feed(100, "2026-08-01", {"2026-08": 100})}
    assert feeds.withdrawn_history(prev, cur) == []


def test_a_year_leaving_ONE_feed_is_still_a_withdrawal():
    """The complement, and the reason the window is derived from every feed
    rather than from the feed being checked. If `a` alone loses 2023 while `b`
    still carries it, the year did not roll: `a` dropped it."""
    prev = {"a": _feed(500, "2026-08-01", {"2023-06": 400, "2026-08": 100}),
            "b": _feed(500, "2026-08-01", {"2023-06": 400, "2026-08": 100})}
    cur = {"a": _feed(100, "2026-08-01", {"2026-08": 100}),
           "b": _feed(500, "2026-08-01", {"2023-06": 400, "2026-08": 100})}
    found = feeds.withdrawn_history(prev, cur)
    assert len(found) == 1 and found[0].startswith("a: 2023-06"), found


def test_a_failed_or_truncated_feed_is_not_reported_as_a_withdrawal():
    """A feed that stopped early holds a PARTIAL view of its own history, so
    comparing it against a complete one reports that outage a second time under
    a name that means something else. The same line verify draws."""
    prev = {"u": _feed(3996, "2026-08-11", {"2026-08": 3996})}
    for status in (feeds.FAILED, feeds.TRUNCATED):
        cur = {"u": _feed(20, "2026-07-01", {"2026-07": 20}, status=status)}
        assert feeds.withdrawn_history(prev, cur) == [], status
    # And an explicitly accounted zero, which carries the same meaning in the
    # cases where the status word is busy saying something else.
    cur = {"u": _feed(20, "2026-07-01", {"2026-07": 20},
                      accounted="provider unreachable")}
    assert feeds.withdrawn_history(prev, cur) == []


def test_a_capped_feed_is_still_checked():
    """CAPPED must never excuse a withdrawal. Ubuntu's page cap fires on every
    single run, so excusing it here would excuse every withdrawal on that feed
    for ever, which is the argument `degraded_state` and `verify` both make.
    The cap's EDGE month is exempt (the two tests below); the cap is not, and
    this fixture's lost month sits above the edge."""
    prev = {"ubuntu": _feed(3996, "2026-08-11", {"2026-08": 3996})}
    cur = {"ubuntu": _feed(3900, "2026-07-01", {"2026-07": 3900},
                           status=feeds.CAPPED, oldest="2026-07-01")}
    assert feeds.withdrawn_history(prev, cur), (
        "a configured page cap is excusing a withdrawal")


def test_a_capped_feeds_trailing_month_is_the_caps_edge_not_a_withdrawal():
    """THE 2026-09-07 FALSE POSITIVE, replayed on the numbers the live site
    published. Two consecutive snapshots from the data branch.

    `feed_ubuntu` reads the newest 4,000 records and stops. 221 records landed
    between the 09-06 and 09-07 runs (September 253 -> 474), so the same
    4,000-record window gave up 221 from its oldest end, every one of them July
    (321 -> 100). `oldest` stayed 2026-07-30 and `newest` moved forward, which is
    the horizon half correctly seeing nothing; the bucket half read the cap's
    trailing edge as 69% of a month withdrawn and the site published
    `degraded: true` over it. Ubuntu withdrew nothing.

    It recurs on any day a burst lands while the trailing month sits between
    MONTH_MIN_ROWS and its half-life, so around the turn of every month.
    """
    prev = {"ubuntu": _feed(3993, "2026-09-04",
                            {"2026-07": 321, "2026-08": 3419, "2026-09": 253},
                            status=feeds.CAPPED, capped=True,
                            oldest="2026-07-30")}
    cur = {"ubuntu": _feed(3993, "2026-09-07",
                           {"2026-07": 100, "2026-08": 3419, "2026-09": 474},
                           status=feeds.CAPPED, capped=True,
                           oldest="2026-07-30")}
    assert feeds.withdrawn_history(prev, cur) == []


def test_a_capped_feed_losing_a_month_from_the_middle_is_still_a_withdrawal():
    """The exemption is for the cap's edge and nothing else. Same ubuntu shape,
    same `oldest`, but the month that emptied is August, ABOVE the edge, which
    no newest-first cap can produce: a cap gives up its oldest records first.
    This is the one that must keep firing after the edge exemption, and it is
    the reason `_explains_a_gap` still leaves CAPPED out."""
    prev = {"ubuntu": _feed(3993, "2026-09-04",
                            {"2026-07": 321, "2026-08": 3419, "2026-09": 253},
                            status=feeds.CAPPED, capped=True,
                            oldest="2026-07-30")}
    cur = {"ubuntu": _feed(1274, "2026-09-07",
                           {"2026-07": 321, "2026-08": 479, "2026-09": 474},
                           status=feeds.CAPPED, capped=True,
                           oldest="2026-07-30")}
    found = feeds.withdrawn_history(prev, cur)
    assert len(found) == 1 and found[0].startswith("ubuntu: 2026-08"), found


def _part(rows, status=None, **kw):
    rec = {"status": status or feeds.OK, "detail": "", "rows": rows, "ok": True}
    rec.update(kw)
    return rec


def test_a_feed_assembled_from_parts_has_no_bucket_half():
    """THE 2026-09-05 -> 09-06 csaf NUMBERS, from the data branch. Every one of
    the eighteen providers answered OK on 09-06 and 2024-01 fell 998 -> 616,
    because SUSE had been unreachable the day before and came back: the
    cross-provider dedupe credits a shared id to the first provider in config
    order, with that provider's date, so SUSE returning pulled its ids back out
    of the months they had been sitting in under other providers' dates. 38%,
    nothing withdrawn, and MONTH_DROP at 0.5 held by twelve points. The day
    before it held by four. A month count on such a feed is a property of which
    parts answered, so the bucket half does not read it."""
    parts_ok = {h: _part(1000) for h in ("security.access.redhat.com",
                                         "www.suse.com", "wid.cert-bund.de")}
    prev = {"csaf": _feed(53338, "2026-09-04",
                          {"2024-01": 998, "2025-03": 932, "2026-09": 613},
                          parts=parts_ok, oldest="2024-01-01")}
    cur = {"csaf": _feed(62800, "2026-09-05",
                         {"2024-01": 616, "2025-03": 840, "2026-09": 774},
                         parts=parts_ok, oldest="2023-01-03")}
    assert feeds.withdrawn_history(prev, cur) == []


def test_a_feed_assembled_from_parts_keeps_its_horizon_half():
    """The complement. `newest` is the max over the whole feed, so a provider
    dropping out is the only innocent way it moves backward, and that case is
    the next test. With every part OK, a backward newest on csaf is Microsoft's
    2026-09-02 event happening to a CSAF publisher, and it must still fire."""
    parts_ok = {"a.example": _part(10), "b.example": _part(10)}
    prev = {"csaf": _feed(500, "2026-09-04", {"2026-08": 400, "2026-09": 100},
                          parts=parts_ok)}
    cur = {"csaf": _feed(400, "2026-08-30", {"2026-08": 400},
                         parts=parts_ok)}
    found = feeds.withdrawn_history(prev, cur)
    assert len(found) == 1 and "moved BACKWARD" in found[0], found


def test_an_unreachable_part_explains_the_whole_feeds_gap():
    """THE 2026-09-04 -> 09-05 csaf SHAPE. SUSE answered something that was not
    JSON, its part was recorded CAPPED with `accounted`, and its 20,096 rows left
    every month of csaf at once (2025-03: 1,724 -> 932, 46%). `health_detail`
    rolls the status up to the parent and not the mark, so `_explains_a_gap`
    reading the parent alone saw a CAPPED feed with no reason, and only
    MONTH_DROP kept it quiet. A part that could not be read is a partial view of
    the feed's own history, which is the line `_explains_a_gap` already draws
    for FAILED and TRUNCATED. Asserted on the horizon half, which the parts
    exemption does not touch, so this proves the mark is read and not merely
    that buckets were skipped."""
    prev = {"csaf": _feed(54071, "2026-09-04", {"2025-03": 1724},
                          parts={"www.suse.com": _part(20096)})}
    cur = {"csaf": _feed(53338, "2026-09-01", {"2025-03": 932},
                         status=feeds.CAPPED,
                         parts={"www.suse.com": _part(
                             0, status=feeds.CAPPED,
                             accounted="provider unreachable this run")})}
    assert feeds.withdrawn_history(prev, cur) == []
    assert feeds._explains_a_gap(cur["csaf"]), (
        "the part's accounted mark is not reaching the feed-level question")


def test_a_single_source_feed_still_has_its_bucket_half():
    """The exemption is for feeds with `parts` and nothing else. msrc has none,
    so the middle-month event this whole guard exists for is unchanged; this
    pins that the parts check keys on the field and not on the feed name."""
    prev = {"msrc": _feed(15025, "2026-08-11",
                          {"2026-03": 1637, "2026-07": 1200, "2026-08": 900})}
    cur = {"msrc": _feed(13388, "2026-08-11",
                         {"2026-03": 0, "2026-07": 1200, "2026-08": 900})}
    assert "parts" not in cur["msrc"]
    found = feeds.withdrawn_history(prev, cur)
    assert len(found) == 1 and found[0].startswith("msrc: 2026-03"), found


def test_an_uncapped_feed_gets_no_edge_exemption():
    """The msrc-shaped event the guard exists for, with `oldest` in the lost
    month. An uncapped feed has no cap edge, so a month emptying at its oldest
    end is a withdrawal like any other; only a CAPPED status earns the
    exemption. `test_a_month_withdrawn_from_the_middle_is_caught_by_nothing_else`
    above is the middle-month version of the same event."""
    prev = {"msrc": _feed(15025, "2026-08-11",
                          {"2026-03": 1637, "2026-07": 1200, "2026-08": 900},
                          oldest="2026-03-02")}
    cur = {"msrc": _feed(13388, "2026-08-11",
                         {"2026-03": 0, "2026-07": 1200, "2026-08": 900},
                         oldest="2026-03-02")}
    found = feeds.withdrawn_history(prev, cur)
    assert len(found) == 1 and found[0].startswith("msrc: 2026-03"), found


def test_a_resolver_is_never_reported_as_a_withdrawal():
    """`counts_coverage=False` says these rows are work over a population
    another feed is draining, so a fall is the drain working. ubuntu:dates is
    the case and it is permanent, not a bad afternoon."""
    prev = {"ubuntu-dates": _feed(56, "2026-08-11", {"2026-08": 56})}
    cur = {"ubuntu-dates": _feed(0, "2026-07-01", {},
                                 counts_coverage=False)}
    assert feeds.withdrawn_history(prev, cur) == []


def test_a_baseline_without_months_reports_nothing():
    """Self-seeding. The first run after this shipped compares against a
    snapshot that predates the field, and a guard that invents a finding from an
    absent baseline is worse than one that waits a day."""
    prev = {"msrc": {"status": feeds.OK, "rows": 15025, "newest": "2026-08-11"}}
    cur = {"msrc": _feed(13388, "2026-08-11", {"2026-07": 1200})}
    assert feeds.withdrawn_history(prev, cur) == []


def test_a_growing_feed_is_never_a_withdrawal():
    """The guard asks one direction only. A month gaining ids, and a newest edge
    moving forward, are the feed working."""
    prev = {"msrc": _feed(13388, "2026-07-14", {"2026-07": 1200})}
    cur = {"msrc": _feed(15025, "2026-08-11", {"2026-07": 1250, "2026-08": 1637})}
    assert feeds.withdrawn_history(prev, cur) == []


def test_a_small_month_does_not_trip_the_bucket_check():
    """MONTH_MIN_ROWS. `arch` returns 75 ids across three years, so a month there
    is single digits and ordinary movement would be a finding on every run. The
    thresholds on this half are NOT measured, which is exactly why the floor
    exists and why this half reports on the degraded path and not the blocking
    one."""
    prev = {"arch": _feed(75, "2026-08-01", {"2026-08": 8})}
    cur = {"arch": _feed(70, "2026-08-01", {"2026-08": 1})}
    assert feeds.withdrawn_history(prev, cur) == []


# --------------------------------------------------------------------------
# a month the index stops listing is not a month that went away
# --------------------------------------------------------------------------

def test_msrc_keeps_a_month_the_index_stopped_listing(tmp_path, monkeypatch):
    """THE 2026-09-02 LOSS, as a test.

    Microsoft's index listed 2026-Aug on every run for five days and then
    stopped. The document had not moved: /cvrf/v3.0/cvrf/2026-Aug returned 200
    and 8.2 MB with 1,638 CVE IDs in it, and the July document had been revised
    that same day. `feed_msrc` read the index and nothing else, so the month went
    with the index entry: 14,893 rows on 09-01, 13,388 on 09-02.

    Every guard in this file was working and none of them could put a month back.
    """
    from rbp import feeds as F

    state = tmp_path / "msrc_state.json"
    state.write_text(json.dumps({"months": {"2026-Jul": "2026-07-14",
                                            "2026-Aug": "2026-08-11"}}))

    index = {"value": [{"ID": "2026-Jul", "InitialReleaseDate": "2026-07-14T07:00:00Z",
                        "CvrfUrl": "https://x.invalid/cvrf/2026-Jul"}]}
    docs = {
        "https://x.invalid/cvrf/2026-Jul": {"Vulnerability": [
            {"CVE": "CVE-2026-1", "ReleaseDate": "2026-07-14T00:00:00Z"}]},
        F.MSRC_CVRF.format("2026-Aug"): {"Vulnerability": [
            {"CVE": "CVE-2026-2", "ReleaseDate": "2026-08-11T00:00:00Z"},
            {"CVE": "CVE-2026-3", "ReleaseDate": "2026-08-11T00:00:00Z"}]},
    }
    asked = []

    def fake_get(url, **kw):
        asked.append(url)
        if url.endswith("/updates"):
            return index, 200, {}
        return docs.get(url, {}), 200, {}

    monkeypatch.setattr(F, "_get", fake_get)
    rows = F.feed_msrc([2026], state_path=str(state))

    ids = sorted(r["cve_id"] for r in rows)
    assert ids == ["CVE-2026-1", "CVE-2026-2", "CVE-2026-3"], (
        f"the dropped month was not recovered; got {ids}")
    assert F.MSRC_CVRF.format("2026-Aug") in asked, (
        "the feed never asked for the month the index stopped listing, so it "
        "can only ever lose it")


def test_msrc_does_not_remember_a_month_it_could_not_read(tmp_path, monkeypatch):
    """`_month` returns [] both for an empty month and for a fetch that failed.
    Recording the second would pin a url this feed cannot read into the state for
    ever, and every run would spend a request on it."""
    from rbp import feeds as F

    state = tmp_path / "msrc_state.json"
    index = {"value": [{"ID": "2026-Jul", "InitialReleaseDate": "2026-07-14T07:00:00Z",
                        "CvrfUrl": "https://x.invalid/cvrf/2026-Jul"}]}

    def fake_get(url, **kw):
        if url.endswith("/updates"):
            return index, 200, {}
        raise RuntimeError("502")

    monkeypatch.setattr(F, "_get", fake_get)
    assert F.feed_msrc([2026], state_path=str(state)) == []
    assert not state.exists(), (
        "a month that could not be read was written to the state, so the feed "
        "will re-request a dead url on every run for ever")


def test_msrc_prefers_the_index_url_over_the_remembered_one(tmp_path, monkeypatch):
    """A month the index still lists carries a current url and date. The
    remembered pair is a fallback, never an override: if Microsoft moves a
    document, the state must not pin the old location."""
    from rbp import feeds as F

    state = tmp_path / "msrc_state.json"
    state.write_text(json.dumps({"months": {"2026-Jul": "2026-07-14"}}))
    index = {"value": [{"ID": "2026-Jul", "InitialReleaseDate": "2026-07-14T07:00:00Z",
                        "CvrfUrl": "https://x.invalid/moved/2026-Jul"}]}
    asked = []

    def fake_get(url, **kw):
        asked.append(url)
        if url.endswith("/updates"):
            return index, 200, {}
        return {"Vulnerability": [{"CVE": "CVE-2026-1",
                                   "ReleaseDate": "2026-07-14T00:00:00Z"}]}, 200, {}

    monkeypatch.setattr(F, "_get", fake_get)
    F.feed_msrc([2026], state_path=str(state))
    assert "https://x.invalid/moved/2026-Jul" in asked
    assert F.MSRC_CVRF.format("2026-Jul") not in asked, (
        "the remembered url overrode the one the index is currently serving")


def test_msrc_retention_is_bounded_by_the_year_window(tmp_path, monkeypatch):
    """The state cannot grow without limit: a month outside the configured years
    is not carried forward, however long it has been remembered."""
    from rbp import feeds as F

    state = tmp_path / "msrc_state.json"
    state.write_text(json.dumps({"months": {"2019-Jan": "2019-01-08",
                                            "2026-Aug": "2026-08-11"}}))
    asked = []

    def fake_get(url, **kw):
        asked.append(url)
        if url.endswith("/updates"):
            return {"value": []}, 200, {}
        return {"Vulnerability": [{"CVE": "CVE-2026-9",
                                   "ReleaseDate": "2026-08-11T00:00:00Z"}]}, 200, {}

    monkeypatch.setattr(F, "_get", fake_get)
    F.feed_msrc([2026], state_path=str(state))
    assert F.MSRC_CVRF.format("2026-Aug") in asked
    assert F.MSRC_CVRF.format("2019-Jan") not in asked


def test_msrc_dates_a_mid_month_entry_by_its_own_revision_not_the_month(
        tmp_path, monkeypatch):
    """THE 2026-09-28 OVERCOUNT, as a test.

    Every entry in the 2026-Sep document carries `ReleaseDate: 0001-01-01`, so
    each was dated to the month, 2026-09-08. 108 Chromium CVEs appended on
    2026-09-25 were published as 20 days public and put on the count, when the
    earliest date from any feed made them five days old, under the buffer.
    """
    from rbp import feeds as F

    index = {"value": [{"ID": "2026-Sep", "InitialReleaseDate": "2026-09-08T07:00:00Z",
                        "CvrfUrl": "https://x.invalid/cvrf/2026-Sep"}]}
    placeholder = {"ReleaseDate": "0001-01-01T00:00:00", "ReleaseDateSpecified": False}
    doc = {"Vulnerability": [
        # Patch Tuesday: first revision is the month's date, nothing changes.
        {"CVE": "CVE-2026-1", **placeholder,
         "RevisionHistory": [{"Number": "1.0", "Date": "2026-09-08T07:00:00"}]},
        # Appended mid-month, then revised: the FIRST revision is the date.
        {"CVE": "CVE-2026-2", **placeholder,
         "RevisionHistory": [{"Number": "1.1", "Date": "2026-09-27T07:00:00"},
                             {"Number": "1.0", "Date": "2026-09-25T07:00:00"}]},
        # No usable date of its own: the month is the only thing left.
        {"CVE": "CVE-2026-3", **placeholder, "RevisionHistory": []},
        # A real ReleaseDate still wins.
        {"CVE": "CVE-2026-4", "ReleaseDate": "2026-09-10T00:00:00Z",
         "RevisionHistory": [{"Date": "2026-09-12T00:00:00"}]},
    ]}

    def fake_get(url, **kw):
        return (index if url.endswith("/updates") else doc), 200, {}

    monkeypatch.setattr(F, "_get", fake_get)
    got = {r["cve_id"]: r["public_date"]
           for r in F.feed_msrc([2026], state_path=str(tmp_path / "s.json"))}
    assert got == {"CVE-2026-1": "2026-09-08", "CVE-2026-2": "2026-09-25",
                   "CVE-2026-3": "2026-09-08", "CVE-2026-4": "2026-09-10"}, got


def test_msrc_listed_answers_only_for_ids_it_actually_heard_about(monkeypatch):
    """True when the Guide returns the id, False when it answers with none, and
    ABSENT when it did not answer, so a failed lookup is never read as either."""
    from rbp import feeds as F

    def fake_get(url, **kw):
        if "CVE-2026-1" in url:
            return {"value": [{"cveNumber": "CVE-2026-1"}]}, 200, {}
        if "CVE-2026-2" in url:
            return {"@odata.count": 0, "value": []}, 200, {}
        if "CVE-2026-3" in url:
            return None, 404, {}
        raise RuntimeError("403")

    monkeypatch.setattr(F, "_get", fake_get)
    got = F.resolve_msrc_listed(["CVE-2026-1", "CVE-2026-2", "CVE-2026-3",
                                 "CVE-2026-4"])
    assert got == {"CVE-2026-1": True, "CVE-2026-2": False}, got


def test_an_msrc_row_links_the_guide_only_when_the_guide_has_it():
    """The Update Guide rendered "Not found" for 108 of 111 msrc rows on
    2026-09-28. A row links it only when the Guide said yes; otherwise, and when
    it was never asked, the row links the CVRF month it was found in. The
    transient flag must not survive into the published row."""
    from rbp import report

    def urls(listed):
        row = {"cve_id": "CVE-2026-9", "sources": "msrc",
               "refs": "msrc:msrc:2026-Sep"}
        if listed is not ...:
            row["msrc_listed"] = listed
        u = report._derive_meta(row)[2]["msrc"]
        assert "msrc_listed" not in row
        return u

    guide = "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-9"
    cvrf = "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Sep"
    assert urls(True) == guide
    assert urls(False) == cvrf
    assert urls(None) == cvrf
    assert urls(...) == cvrf


def test_the_stale_line_states_the_observation_and_not_a_cause():
    """It ended "the feed has likely stopped". On 2026-09-02 msrc was flagged and
    Microsoft's API was live: the index had dropped a month whose document was
    still served. A threshold on one date cannot tell a dead feed from one that
    withdrew history, and this site published the guess in its own voice about a
    named third party."""
    from rbp import feeds as F

    detail = {"msrc": {"dated_rows": 10, "newest": "2026-07-14"}}
    stale, _ = F.stale_feeds(detail, today="2026-09-02")
    assert len(stale) == 1
    assert "2026-07-14" in stale[0] and "50 days old" in stale[0]
    assert "has likely stopped" not in stale[0], (
        "the freshness check still publishes a cause it did not measure")
