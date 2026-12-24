"""
The pinned CNA roster, which is the coverage denominator (review Part 2, condition 1).

Coverage was measured against a denominator recounted from the corpus every run:
the number of distinct assigners with at least one published CVE in a rolling
window `coverage.WINDOW_YEARS` wide. That number moves for reasons that have
nothing to do with this
site's reach. It grows as CNAs publish, shrinks as the window rolls, and steps
overnight on 1 January. A percentage trended over a base like that is weather, not
progress, and the launch gate is a threshold on exactly that percentage.

So the denominator is now the CVE Program's own list of certified CNAs, pinned in
`roster_data/cna_roster.json` and refreshed deliberately rather than incidentally.

TWO CONSEQUENCES, BOTH WORTH STATING PLAINLY.

The roster is LARGER than the corpus-derived count: 539 certified CNAs against 434
distinct recent assigners. So coverage drops when measured honestly, from 27.9% to
about 22%. The 105 difference is CNAs that have published nothing in the window,
and a CNA that has published nothing is still a CNA whose advisories this site
cannot read and which may hold reserved IDs. Excluding them flattered the figure.

And the roster can go stale. A pinned file that silently drifts from the Program's
own list is a denominator nobody is measuring. `tests/test_roster.py` fetches the
live list and fails when the pinned copy has drifted beyond a tolerance, so the
refresh is a deliberate commit with a visible diff rather than a background number
that moved.

REFRESHED WEEKLY, AUTOMATICALLY, SINCE 2026-12-24. The drift test reached 27
against a tolerance of 25 and failed every commit until someone refreshed by
hand, which is the second time (the first was 2026-10-27, see deploy.yml). The
refresh is now `python -m rbp.roster refresh`, run by
`.github/workflows/roster.yml` every Monday. It is still a commit with a visible
diff: the job runs the full suite against the new file first, commits only if it
passes, and the commit message lists every CNA added and removed. The
denominator still moves only in that commit, never inside a build. `refresh()`
refuses a live list that is less than half the pinned one, so a bad fetch cannot
empty the denominator.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROSTER_PATH = os.path.join(HERE, "roster_data", "cna_roster.json")

# The Program's own published list. Not an API this project should poll on every
# run: it is a slowly-changing roster, and pinning it is the point.
SOURCE_URL = ("https://raw.githubusercontent.com/CVEProject/cve-website/dev/"
              "src/assets/data/CNAsList.json")

# How far the pinned roster may drift before the drift test fails. Certification
# adds a handful of CNAs a month, so a tolerance in the tens catches "this has not
# been refreshed in a year" without failing on "three were added last week".
MAX_DRIFT = 25

# How old the pinned roster may be before the drift test complains, in days.
MAX_AGE_DAYS = 120


def load(path=None):
    """The pinned roster. Raises if it is missing or unreadable.

    Deliberately strict. A missing roster silently falling back to the
    corpus-derived count would restore the moving denominator the gate exists to
    avoid, and it would do it invisibly.
    """
    path = path or ROSTER_PATH
    try:
        d = json.load(open(path))
    except Exception as e:
        raise SystemExit(
            f"cannot read the pinned CNA roster at {path}: {e}. The coverage "
            "denominator and therefore the launch gate depend on it. Refusing to "
            "fall back to a corpus-derived count, which is the moving base the "
            "pinned roster exists to replace.") from e
    names = {e["short_name"] for e in d.get("cnas") or [] if e.get("short_name")}
    if not names:
        raise SystemExit(f"the pinned CNA roster at {path} lists no CNAs")
    return {
        "names": names,
        "count": len(names),
        "fetched": d.get("fetched"),
        "source": d.get("source"),
    }


def age_days(roster, today=None):
    """How stale the pinned roster is, or None if it carries no date."""
    if not roster.get("fetched"):
        return None
    try:
        then = dt.date.fromisoformat(roster["fetched"])
        now = dt.date.fromisoformat(today) if today else dt.date.today()
    except ValueError:
        return None
    return (now - then).days


def normalise(name):
    """CNA short names vary in punctuation across sources (GitHub_M vs GitHub-M).

    The same normalisation clock._same_name uses. Matching the corpus's assigner
    strings against the roster's short names without it would undercount coverage
    for exactly the CNAs whose names contain punctuation.
    """
    return (name or "").lower().replace("_", "").replace("-", "").replace(" ", "")


def index(roster):
    """normalised short name -> canonical short name."""
    return {normalise(n): n for n in roster["names"]}


# A live list smaller than this share of the pinned one is treated as a bad fetch,
# not as the Program decertifying half its CNAs.
MIN_LIVE_SHARE = 0.5


def _fetch_live(url=SOURCE_URL, timeout=60):
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return json.loads(r.read())


def build(live, today):
    """The pinned-file document for a live CNAsList.json, in the committed format:
    one entry per CNA with a short name, sorted case-insensitively."""
    seen = {}
    for e in live:
        name = (e.get("shortName") or "").strip()
        if name and name not in seen:
            seen[name] = (e.get("organizationName") or "").strip()
    cnas = [{"short_name": n, "organization": o}
            for n, o in sorted(seen.items(), key=lambda kv: kv[0].lower())]
    return {"source": SOURCE_URL, "fetched": today, "count": len(cnas), "cnas": cnas}


def refresh(path=None, today=None, fetch=_fetch_live):
    """Re-pin the roster from the Program's live list.

    Returns (added, removed) as sorted lists of short names. Writes nothing and
    returns ([], []) when the membership is unchanged, so an unchanged list does
    not produce a commit that only moves the date. Raises ValueError when the live
    list is empty or less than MIN_LIVE_SHARE of the pinned one.
    """
    path = path or ROSTER_PATH
    today = today or dt.date.today().isoformat()
    pinned = load(path)
    live = fetch()
    if not isinstance(live, list):
        raise ValueError("the live roster is not a JSON list")
    doc = build(live, today)
    if doc["count"] < MIN_LIVE_SHARE * pinned["count"]:
        raise ValueError(
            f"the live roster lists {doc['count']} CNAs against {pinned['count']} "
            "pinned; refusing to re-pin from what looks like a bad fetch")
    names = {c["short_name"] for c in doc["cnas"]}
    added = sorted(names - pinned["names"], key=str.lower)
    removed = sorted(pinned["names"] - names, key=str.lower)
    if not added and not removed:
        return [], []
    with open(path, "w") as f:
        f.write(json.dumps(doc, indent=1, ensure_ascii=True))
    return added, removed


def _main(argv):
    if argv[:1] != ["refresh"]:
        print("usage: python -m rbp.roster refresh", file=sys.stderr)
        return 2
    before = load()["count"]
    added, removed = refresh()
    if not added and not removed:
        print(f"roster unchanged: {before} CNAs")
        return 0
    after = load()["count"]
    print(f"roster refreshed: {before} -> {after} CNAs (+{len(added)} / -{len(removed)})")
    for n in added:
        print(f"  + {n}")
    for n in removed:
        print(f"  - {n}")
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
