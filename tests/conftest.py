"""
Shared test setup: make the suite hermetic against the environment.

Every posture lever in this project is an environment variable, because they are
wired to repository variables so that changing one is a settings change rather than
a commit. That is right for operating the site and wrong for testing it: a test
whose result depends on an ambient variable is not a test.

This was not theoretical. `RBP_REHEARSE` was added to the workflow's top-level env
block, so it reached the `test` job and switched off the gate demotion that
`test_launching_below_gate_fails_closed_and_still_publishes` exists to assert. The
suite failed with "LAUNCHED, / is the dashboard" printed from a pytest temp
directory: the test being told by its environment to expect the opposite of its own
point. Scoping the variable to the build job fixed that instance; this fixes the
class.

Tests that need a lever set it themselves with monkeypatch and reload the module,
which several already do. This only guarantees the starting state.
"""
from __future__ import annotations

import os

import pytest

import _sitefixture

from rbp import feeds

# Defined in _sitefixture, which unlike `conftest` is a unique module name.
# See the note there.
POSTURE_VARS = _sitefixture.POSTURE_VARS


@pytest.fixture(autouse=True)
def _hermetic_csaf_cursor(tmp_path, monkeypatch):
    """No test may read or write the real CSAF read marks.

    `feed_csaf` keeps per-provider read marks in data/csaf_state.json so a run
    reads what changed rather than the whole catalogue. Without this fixture two
    things go wrong at once, and both did on 2026-08-29 within a minute of the
    cursor landing:

      - the suite WROTE data/csaf_state.json on the developer's machine, so
        running the tests changed what the next real run would fetch;
      - marks leaked between tests, so a provider "already read" by an earlier
        test returned nothing in a later one and twelve tests failed on state
        they never set.

    Per-test rather than session-scoped, because the leak is between tests and a
    session-scoped temp file would still let the second test see the first
    test's marks.
    """
    monkeypatch.setattr(feeds, "CSAF_STATE",
                        str(tmp_path / "csaf_state.json"), raising=False)
    # AND THE MSRC MONTH LIST, for exactly the same two reasons. `feed_msrc`
    # remembers month ids so the index dropping one cannot delete a month it has
    # already read; without this the suite would write the developer's real
    # data/msrc_state.json, and a month "already known" from one test would be
    # re-fetched in another that never set it.
    monkeypatch.setattr(feeds, "MSRC_STATE",
                        str(tmp_path / "msrc_state.json"), raising=False)
    # AND UBUNTU'S REMEMBERED READ. `feed_ubuntu` tops a short walk up from
    # data/ubuntu_state.json, so a test that left one behind would hand the next
    # test a tail it never served, and a short read would stop truncating.
    monkeypatch.setattr(feeds, "UBUNTU_STATE",
                        str(tmp_path / "ubuntu_state.json"), raising=False)


@pytest.fixture(autouse=True, scope="session")
def _hermetic_environment():
    """Clear every posture lever before the suite runs, and restore afterwards.

    Session-scoped rather than per-test, because the modules that read these do so
    at import time and a per-test clear would fight every monkeypatch.setenv the
    suite already relies on.
    """
    saved = {k: os.environ.get(k) for k in POSTURE_VARS}
    for k in POSTURE_VARS:
        os.environ.pop(k, None)
    # Reload the modules that capture these at import, so the cleared state is the
    # one under test rather than whatever was captured first.
    import importlib
    for mod in ("rbp.clock", "rbp.site"):
        try:
            importlib.reload(importlib.import_module(mod))
        except Exception:
            pass
    yield
    for k, v in saved.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v


# --------------------------------------------------------------------------
# the built site, for the tests that assert on OUTPUT
# --------------------------------------------------------------------------
#
# Session-scoped and hermetic. See tests/_sitefixture.py for why these exist:
# three modules used to find the site by looking for `./site` on disk and skip
# when it was absent, which is always, on every CI runner, including the job that
# gates the publication.
#
# In the top-level conftest rather than in a helper each module imports, so the
# fixtures are inherited by tests/render/ too and there is one build per posture
# per session rather than one per module.


@pytest.fixture(scope="session")
def built_site(tmp_path_factory):
    """The PRE-LAUNCH build: / is the holding page, the dashboard is
    /overview.html, robots.txt disallows everything.

    The default because it is the posture the site is actually in today, and
    because it is the one the copy assertions were written against: they glob the
    dashboard pages excluding index.html, which only means what they intend when
    index.html is the holding page.
    """
    return _sitefixture.build(tmp_path_factory.mktemp("prelaunch"), launched=False)


@pytest.fixture(scope="session")
def built_site_launched(tmp_path_factory):
    """The LAUNCHED build: / is the dashboard.

    Not a variant to check later. Several writers are gated on `launched`, so a
    pre-launch-only fixture cannot reach them at all.
    """
    return _sitefixture.build(tmp_path_factory.mktemp("launched"), launched=True)
