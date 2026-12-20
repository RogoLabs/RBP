# Feed expansion plan

How the feed inventory grows from 9 sources to whatever the ceiling turns out to be, and
what the coverage number is allowed to mean while it happens.

Drafted 2026-08-22. Sections 0, 1, 4 (Tiers 0 and 1) and the top of section 5 were
measured against the pinned roster (539 CNAs, fetched 2026-08-22) and the local corpus
(381,619 records), with `msrc`, `csaf`, `arch`, `mozilla` and all 46 OSV ecosystems fetched
live. Tier 2 and Tier 3 are estimates and are labelled as such in every table. One estimate
has already been checked and cancelled outright, which is section 4's argument for checking
the rest before writing any of it.

---

## 0. The ask, and the correction it needs

The instruction was "50% is the minimum, get as close to 100% as possible." The second
half of that is not reachable, and the reason is arithmetic rather than effort. This
section is the correction. The rest of the document is the plan under the corrected
target, and the corrected target is still ambitious.

There are **two** ceilings, they bracket the problem from opposite sides, and the 50% gate
sits between them. Both are measured against the live `origin/data` run of 2026-08-23
(`cnas_effective` 117, `cnas_sighted` 152, roster 539).

**Ceiling A, the current feed set: 28.2%.** If every CNA the nine feeds sight even once
were promoted to 3-plus sightings, `cnas_effective` would be 152, which is 28.2% of the
roster. **No amount of tuning reaches the gate.** The 50% threshold cannot be cleared
without new feeds, and clearing it needs ~118 CNAs the current feeds see zero published
CVEs from. This bound is the panel's, and it is the one that says the plan is necessary.

**Ceiling B, any feed set: 68.8%.** Derived below. This is the one that says the plan has
an end.

The band is therefore **28.2% to 68.8%**.

> **The gate moved on 2026-08-23, after this section was written.** The 50%-of-roster
> threshold was retired precisely because of the two ceilings above: it was never
> re-derived when the metric changed underneath it, and it sat 21.8 points above what the
> current feed set can reach. The gate is now **top-50-CNAs-by-volume at 80%, on the same
> 3-sighting floor**, with no roster-share floor beside it. Both ceilings still bound the
> roster share, which is still measured and published; it just no longer gates anything.
> Sections 4 and 5 are written against the new gate. Section 6 records the re-derivation.

**`cnas_effective` cannot exceed 68.8% of the roster.** The gate figure counts roster
CNAs for which at least `MIN_SIGHTINGS` (3) of their **published** CVEs were surfaced by
our feeds inside the rolling window. A CNA that has not published three CVEs in the
window cannot be counted no matter how many feeds we read, because there is nothing to
sight.

| bound | roster CNAs reaching >= 3 published | % of 539 |
|---|---:|---:|
| window 2024-2026 (what the site uses) | 371 | **68.8%** |
| window 2022-2026 | 384 | 71.2% |
| window 2020-2026 | 390 | 72.4% |
| unbounded window, every CVE ever | 392 | **72.7%** |

> **The window widened to four years on 2026-09-05, so "what the site uses" is now the
> 2023-2026 row, which this table does not have.** Re-measured against the corpus of that
> date: 2024-2026 scores 373 (69.2%), **2023-2026 scores 382 (70.9%)**, 2022-2026 387,
> 2020-2026 393, unbounded 395. Do not difference those against the table above; the
> corpus has grown since it was taken, which is why the old window re-measures at 373
> rather than 371. Read the shape, which is unchanged: the ceiling is flat past about
> four years, and widening to the beginning of the CVE Program still buys under three
> points.
>
> **Ceiling B is therefore 70.9%, not 68.8%**, and every figure in the sections below is
> measured against the three-year window and has NOT been re-derived: the 68.8%, the 371,
> the 117 of 371, and section 1's volume distribution. Re-derive them from a live run
> rather than from the corpus, because the reachable count is a corpus property and the
> position within it is not. The reasoning for four years is in the block comment on
> `coverage.WINDOW_YEARS`.

128 roster CNAs published nothing at all in the current window. 147 have never published
three CVEs under any assigner string that matches their roster short name. A perfect
omniscient feed inventory scores 68.8%, and widening the window to the beginning of the
CVE Program buys 3.9 points and costs the window its meaning.

So the honest formulation of the goal is:

> **Target: 100% of the reachable set, which is 68.8% of the roster.**
> Publish both numbers, always together, with the ceiling named.

Everything below is measured against **371**, not 539. Current position is **117 of 371
reachable, 31.5%**, which is the same fact as 21.7% of the roster.

On the gate's own metric the position is **31 of the top 50 by volume, 62%**, needing 40.

**Do not respond to the ceiling by moving the denominator.** Lowering `MIN_SIGHTINGS`
raises coverage on paper, and it is the same constant inference uses to decide whether it
is willing to attach a CNA's name to a row. It was deliberately made the same constant.
Loosening it to clear a gate would mean the site starts naming CNAs it has seen twice, to
make a coverage number look better. That is the single change this plan forbids outright.

---

## 1. Where the missing coverage actually is

254 reachable CNAs are currently unsighted. Their volume distribution is the whole story
of what this project costs:

| published CVEs in window | reachable CNAs | still missing | missing share |
|---|---:|---:|---:|
| 1,000+ | 17 | 2 | 12% |
| 200 to 999 | 44 | 21 | 48% |
| 50 to 199 | 85 | 45 | 53% |
| 10 to 49 | 132 | 106 | 80% |
| 3 to 9 | 93 | 80 | 86% |

The missing CNAs hold 24.5% of window volume between them. **186 of the 254 published
fewer than 50 CVEs in three years.** There is no aggregate feed that carries them. Each
one is a vendor with its own advisory page, or a national CERT, and each one is a
separately written, separately maintained parser that buys exactly one CNA.

The 20 largest missing CNAs, which is where the first half of the work is:

```
14,264 Patchstack      552 Samsung_Mobile   420 twcert       299 juniper
 1,961 WPScan          531 qualcomm         418 MediaTek     285 Google_Devices
   715 dell            531 google_android   366 CERTVDE      281 hpe
   597 siemens         526 TR-CERT          364 fortinet     276 JetBrains
                       508 sap              356 HCL          206 autodesk
                       444 huawei           337 qnap         206 ProgressSoftware
```

Note `siemens`: it is already a configured CSAF provider. It is missing because **`csaf`
and `msrc` are in the `deep` profile and the gate measures the `weekly` profile**, which
is nine feeds. Some of the gap is not missing code at all.

---

## 2. The rule that has to come before any new feed

A feed can raise coverage while being structurally incapable of finding a single RBP.

Coverage counts sightings of **published** CVEs. RBP detection needs a public reference to
an ID that has **no published record**. A feed that only ever lists CVEs after they are
published, an NVD mirror, a vendor page that links out to cve.org, an aggregator that keys
off published records, credits its CNAs on the coverage number and can never surface the
thing the site exists to publish. Adding feeds to hit 50% without this rule is a way to
pass the launch gate while making the site's actual claim weaker.

The same divergence shows up on the other side. `msrc` was run live on 2026-08-22: **10,516
referenced IDs, and exactly one new CNA** (`google_android`). Microsoft's own output is
already sighted through other feeds many times over. Volume is not yield, in either
direction.

This is not hypothetical. In the 2026-08-20 snapshot, per-feed RBP yield was:

```
feed      RBP rows   sole-source rows
osv          411          42
ghsa         371           5
debian       230          36
ubuntu       113           0
alpine        81          23
alas          71           0
redhat        62          10
mozilla        0           0
arch           0           0
```

`mozilla` and `arch` are in the profile the gate is measured on. They contribute to
coverage and have produced no RBP row. They may be doing useful corroboration work, and
`arch` is cheap, so this is not an argument to remove them. It is proof that the two
properties come apart, and that nothing currently measures the difference.

**Admissibility test. A candidate feed is merged only if it clears both:**

1. **Marginal CNA yield >= 1.** At least one roster CNA crosses 3 sightings that no
   already-merged feed crosses. Measured, not argued.
2. **Disclosure lead > 0.** At least one referenced ID in a 90-day backtest was, at the
   time of reference, either absent from the corpus or in RESERVED state. A feed that has
   never referenced an unpublished ID is a publication mirror.

A feed that clears (1) and fails (2) may still be merged, and is then **tagged
`corroborating` and excluded from the coverage numerator**. It can strengthen a row it did
not find. It cannot credit a CNA as observable.

This means `coverage.compute` grows a source filter, and `cnas_effective` is computed over
detecting feeds only. **The cost of that honesty was measured, and it is close to zero.**
`arch` and `mozilla` were fetched live on 2026-08-22: 62 and 607 IDs, reaching 11 roster
CNAs at 3 or more sightings between them (`GitHub_M`, `Go`, `apache`, `apple`, `curl`,
`hackerone`, `isc`, `mitre`, `mozilla`, `redhat`, `suse`). Ten of those eleven are covered
several times over by `debian`, `ubuntu`, `osv` and `ghsa`, so the realistic drop is
**0 to 1 CNA**, not the material fall an earlier draft of this section assumed.

That makes the split cheap to do and therefore inexcusable to defer. It ships before the
expansion, so the expansion is never measured against a base that flattered it.

> ### MEASURED 2026-08-24. Every merged feed, scored against all the others.
>
> `python -m rbp.feedlab audit`, offline against the corpus and the recorded baseline
> (32,704 ids, 12 feeds, 137 effective roster CNAs). Full scorecards in `feedlab/`.
>
> | feed | verdict | marginal CNAs | lead refs | unpublished now |
> |---|---|---:|---:|---:|
> | osv | detecting | 19 | 4,762 | 460 |
> | csaf | detecting | 11 | 582 | 171 |
> | debian | detecting | 9 | 0 | 401 |
> | redhat | detecting | 3 | 1,515 | 103 |
> | ubuntu | detecting | 3 | 22 | 113 |
> | msrc | detecting | 2 | 4,677 | 3 |
> | alas | detecting | 1 | 393 | 75 |
> | alpine | detecting | 1 | 0 | 107 |
> | ghsa | detecting | 1 | 1,364 | 371 |
> | samsung | detecting | 1 | 260 | 76 |
> | mozilla | **corroborating** | 0 | 34 | 0 |
> | arch | **unmeasurable** | 0 | 0 of 0 dated | 0 |
>
> Marginal figures are each measured against ALL THE OTHERS, so they do not sum: two feeds
> that uniquely cover the same CNA each score 0.
>
> **The answer to this section's open question: the split would exclude nothing, and the
> numerator would fall by zero CNAs.** The estimate above was "0 to 1", from an argument
> about which feeds cover which CNAs. Measured, it is 0, and for a better reason than the
> argument gave: no merged feed is a proven publication mirror.
>
> `mozilla` is corroborating rather than mirroring. It adds no marginal CNA, and it has
> referenced 34 ids ahead of their publication, median 6 days. It can strengthen a row it
> did not find, and it clears admissibility test 2, so it stays in the numerator.
>
> **`arch` is unmeasurable, and getting that wrong was this harness's own first defect.**
> It returns 62 references and dates none of them, so its historical lead is 0 out of 0.
> The classifier read that as "no disclosure lead" and returned `reject`, which is a claim
> the data cannot support: the same "cannot read is not nothing to read" error that
> `feeds.record_feed` and `inference.summarise_state` both exist to avoid, committed by the
> tool built to police it. A feed nobody has measured is not a proven mirror, and excluding
> it would lower a launch gate on the strength of a missing date field. Fixed, and
> `tests/test_feedlab.py` asserts the distinction in both directions.
>
> Note what the table also shows: `debian` and `alpine` date nothing either, and both clear
> test 2 only on `unpublished_n`. The distro trackers are the shape this measure is weakest
> on, and the site's largest single source of rows is one of them.

> ### CORRECTED 2026-09-06. The exclusion was firing on the wrong verdict, and the marginal
> ### figures above were arithmetic the pipeline does not use.
>
> Three findings, in the order they fell out of each other. All three are in the same
> direction: **the harness was reporting a candidate as better than it is.**
>
> **1. Sightings were combined by adding per-CNA counts.** A sighting is a published CVE the
> site saw, and `coverage.compute` counts DISTINCT ids, so two feeds referencing one CVE are
> one sighting. The harness added the two counts, which credited a feed for re-referencing
> what the merged set already had: precisely the mirror test 1 exists to refuse. Combining
> on the union of ids instead, ten of the fifteen committed cards lose marginal CNAs no id
> had earned: `alas` 2 -> 0, `debian` 4 -> 0, `ubuntu-osv` 4 -> 0, `ghsa` 3 -> 0, `alpine`
> 1 -> 0, `osv` 5 -> 1, `redhat` 6 -> 3, `csaf` 84 -> 80.
>
> **2. `corroborating` was one word doing two jobs, and `cli.run` read the wrong one.** This
> section defines the exclusion on one combination: clears (1), FAILS (2). A publication
> mirror. `classify` returned the same word for the opposite shape, fails (1) and clears
> (2), and `corroborating_feeds` reads the verdict string, so `mozilla`, `samsung` and
> `ubuntu` were all in the live run's published `corroborating_feeds` on 2026-09-06 with
> lead references apiece and not a mirror among them. The correct answer was already in the
> table above: "`mozilla` ... clears admissibility test 2, **so it stays in the numerator**."
> It did not stay in the numerator.
>
> It cost nothing while the marginal figures were inflated, because a feed with a wrongly
> marginal CNA never reached that branch. Fixing (1) put five of the site's largest feeds on
> it, which would have dropped `alas`, `debian`, `ghsa`, `alpine` and `ubuntu-osv` out of the
> site's own coverage numerator on a rule that was never about them.
>
> Now five verdicts: `detecting`, `redundant`, `corroborating`, `unmeasurable`, `reject`, and
> **only `corroborating` leaves the numerator.** Re-audited, the exclusion set is EMPTY, which
> is the same answer this section reached on 2026-08-24 for a better reason than it had:
> there is no publication mirror in the profile. `cnas_effective` is 263 with the exclusion
> and 263 without it, so no published figure moves.
>
> **3. The baseline those figures are marginal to was colder than the site.** Same commit,
> same window, same fifteen feeds: `csaf` returned 42,659 rows here against the live run's
> 62,800, worth 16 effective roster CNAs, because `deploy.yml` caches `data/csaf_state.json`
> and a local state is only as deep as the runs that happened locally. Thirteen roster CNAs
> sat below the sighting floor here and were already effective live, three more were unsighted
> here entirely, and 247 + 16 = 263. The live run publishes the
> answer four times a day, so it is now PINNED in `feedlab/_live.json` the way the roster is,
> every card carries `live.cnas_new_effective` beside the local figure, and the verdict
> follows the live one. Full reasoning in `feedlab/README.md`.

---

## 3. The harness, which is built before the second feed

Thirty new adapters written by hand and merged on judgement is how this project acquires
thirty silent failure modes. The feed count is going up by roughly 4x; the per-feed
guarantees have to get stronger, not weaker, or the one error the site cannot tolerate
(a feed quietly shrinking to nothing while the build reports success) becomes 4x more
likely to be somewhere nobody is looking.

**`rbp/feedlab.py`, a scoring harness. One command, one candidate, one verdict.**

```
python -m rbp.feedlab score <name>
```

`--years` defaults to the window `cli.run` gathers, read from
`coverage.WINDOW_YEARS` rather than typed here. It was the literal `2025,2026` in
three subcommands and stayed that way when the window became four years, so every
scorecard committed before 2026-09-06 measures a candidate over two years against
a pipeline that reads four.

emits, for a single candidate, against the live corpus and the current merged set:

| field | why it is there |
|---|---|
| `ids` | referenced IDs in scope |
| `cnas_new_effective` | roster CNAs crossing 3 sightings that nothing else covers, against the baseline THIS MACHINE recorded |
| `live.cnas_new_effective` | the same question against the set the SITE has, from the pinned live run. **The number that justifies the merge**, and the one the verdict follows. `live.rows_short` says how much colder this machine was when the card was written |
| `combine` | `union` or `sum`: which arithmetic produced the figure above. Only `union` matches what `coverage.compute` counts |
| `rbp_rows`, `rbp_sole_source` | did it find anything, and anything nobody else found |
| `disclosure_lead_n`, `disclosure_lead_pct` | admissibility test 2 |
| `wall_seconds`, `bytes` | against the 15-minute warm-run budget |
| `stability` | ids on 3 fetches 24h apart, over ONE window; a feed whose count swings 40% on its own has no usable shrink baseline |

The harness writes `feedlab/<name>.json`, and the merge commit includes it. **No feed
is merged without its scorecard in the diff.** That is the artefact that makes this plan
auditable from outside, in the same way the launch checklist is.

> **BUILT 2026-08-24, and the path above is a correction.** This section said
> `data/feedlab/<name>.json`. `.gitignore` line 3 is `data/`, because the 583 MB corpus
> lives there, so a scorecard written under `data/` could never appear in any diff and the
> rule it exists to enforce would have been decorative from the day it was written. The
> scorecards are in `feedlab/`, which is committed; the baseline's working state, which
> holds every referenced id from every merged feed, stays under `data/` and stays ignored.
> `tests/test_feedlab.py` asserts both directions with `git check-ignore`, so the split
> cannot silently invert.
>
> Two fields are honest about their own limits rather than reported as measurements.
> `stability` is null until a feed has been fetched at least twice, because one invocation
> cannot produce "ids on 3 fetches 24h apart" and returning a number anyway is how a
> scorecard field becomes decoration. And `disclosure_lead` is a backtest against today's
> corpus: an id referenced while reserved and published an hour later scores 0 and reads as
> a mirror, so the measure UNDERSTATES lead. That is the safe direction. It can refuse a
> good feed; it cannot admit a mirror.

**Three guards that must exist before feed 10, not after feed 30:**

- **Per-feed shrink baselines survive the profile change.** `compare_magnitudes` compares
  a feed's row count to its own previous run. Adding feeds to the weekly profile creates
  N feeds with no baseline, and the function skips any feed whose previous count is
  missing. Ten new feeds means ten feeds silently exempt from the shrink guard on their
  first run and, if one of them fails on run one, exempt forever, because `was <= 0` also
  skips. Fix: a new feed's first successful run seeds its baseline from the scorecard, and
  a feed with no baseline after two runs is a build warning.
- **A failure budget, expressed as a fraction.** Today one feed failing is visible.
  With 40 feeds, three failing is a rounding error in the log and a real hole in coverage.
  The gate must fail if **any detecting feed that contributed to the last published
  `cnas_effective` is FAILED this run**, because that is coverage silently dropping below
  the gate the site is publishing against.
- **Runtime.** Warm run is 9 minutes against a 15-minute target and a 6-hour hard limit.
  Feeds are independent; `gather` is a serial `for` loop. Parallelising it is a
  prerequisite for the count going past ~15, and it must preserve per-feed health
  recording exactly as it is, because that recording is the shrink guard's input.

> **BUILT 2026-09-07, all three, and the second is narrower than its bullet asks for.**
>
> **Seeded baselines.** `feeds.scorecard_baselines` reads `ids` from the committed
> `feedlab/<name>.json` for every feed in the profile, and `compare_magnitudes` compares
> against it whenever the previous run recorded no positive count: a first run, or the run
> after a failure, which was the exempt-for-ever case. A real previous count always
> outranks the card, because the card is one measurement and can sit above what the
> profile reads. Checked before trusting it, against the 2026-09-07 live run: fourteen of
> fifteen cards are within 1% of the live row count; `csaf`'s card is 42,659 against a
> live 63,184, which understates and is therefore lenient, and `ubuntu` was truncated
> that day. `feeds.baseline_gaps` publishes `feeds.unbaselined`: a feed on its second
> run or later with no previous count and no card. A warning beside
> `freshness_unmeasurable`, not a degradation, because nothing has been measured as
> worse; something has not been measured.
>
> **The failure budget weighs, and does not block.** `coverage.compute` publishes
> `effective_by_feed`: for each feed, the number of effective roster CNAs that fall below
> the sighting floor without its sightings, an exact recomputation rather than a share,
> so a feed that only corroborates weighs nothing however many rows it returns.
> `coverage.bearing_failures` names any feed FAILED this run that carried a positive
> weight in the LAST PUBLISHED run, as its own degraded reason and its own block on
> `/status`. The bullet says the gate must fail. It does not, for a reason decided after
> the bullet was written: on 2026-08-31 one feed's bad afternoon froze the site for two
> runs, and `verify` was changed so a shortfall the run has recorded publishes as
> degraded rather than publishing nothing. A failed feed's sightings are absent from THIS
> run's figure, so `publish gate` already fails on a loss that takes the site below the
> gate. What was missing was legibility, three failures out of forty reading as the
> coverage they carried rather than as a count, and that is what shipped. The map is
> keyed by feed name, several of which are also CNA short names, so it needed its own
> entry in `publish._NAME_OK_PATHS`; any future field holding feed names will too.
>
> **`gather` runs adapters on four worker threads and records on one.** The split is at
> the adapter call: fetching and parsing are concurrent, and the status stamp, the
> freshness fields, the month buckets and the merge into `refs` all run on the calling
> thread in profile order, so "first source wins" for product and description means what
> it meant. `FETCH_BYTES` is locked. Every feed records `seconds`, and the run prints the
> wall clock beside the per-feed sum. **Measured once, on this machine, 2026-09-07, full
> weekly profile, four workers:**
>
> | | seconds |
> |---|---:|
> | wall clock | 1,073 |
> | summed across the fifteen feeds | 1,548 |
> | `csaf` alone (3 providers on budget, 3 catching up) | 986 |
> | `ghsa`, the next longest | 207 |
>
> Read the third row before the first two. The wall clock is now the longest single feed
> and everything else finished underneath it, which means the gain is bounded by `csaf`
> and a fifth worker would buy nothing until `csaf` itself is shorter: its providers are
> read serially inside the adapter, each bounded by `CSAF_PROVIDER_BUDGET_S`. On the
> runner, where the read marks are warm and `csaf` takes a few minutes, the bound moves to
> `ghsa` and the same fourteen other feeds hide under it. Four is a ceiling on concurrent
> downloads and was picked rather than measured: the runner's memory under fifteen
> adapters at once has not been observed, and the `seconds` field is what the next change
> to `GATHER_WORKERS` should be made from.

> **Two silent-shrink defects were found by building the harness, and both are fixed.**
> Neither is in the list above, and both are the same shape as the ones that are: a state
> an adapter recorded and something else discarded.
>
> **`gather` erased every cap in the same call that recorded it.** It re-stamped any feed
> whose status was not in `(TRUNCATED, FAILED)`, and `CAPPED` was missing from that tuple.
> `feed_ghsa` records `CAPPED` when it runs out of pages rather than out of data, and the
> caller overwrote it with `ok` on every run, so `health_summary`'s `capped` list could
> never be non-empty and `stats["limitations"]`, the field the site publishes to say which
> feeds are read over a shorter window than the trackers, was permanently empty. The live
> 2026-08-20 snapshot reads `ghsa ok 3321 ids`. Two tests already asserted that GHSA
> records its cap, and both passed throughout, because both call the adapter directly and
> the pipeline never does.
>
> **`feed_csaf` recorded no health at all**, on the one adapter that fans out to more than
> a dozen third parties. A provider answering 401 on every advisory, a provider behind a
> WAF returning 403, and a provider whose 121 directories were cut to 12 all reported
> identically to a clean read, because `gather` filled in `ok, N ids` from the providers
> that did work. It now records unreachable providers, capped directory listings and
> providers that yielded nothing, named, every run. That last one is the standing version
> of this document's own note that "the provider list has never been validated against what
> it actually yields".

> ### MEASURED 2026-08-26. The GHSA cap, and the rows no cap could have reached.
>
> The recorded cap above was correct and understated. `feed_ghsa` read the newest 4,000
> reviewed advisories in one descending scan, which is **83 days** (2026-05-18 to 08-26).
> 9,512 reviewed advisories were published between 2026-01-01 and 08-26, so the scan
> covered **42% of the year it reported on**, at a roughly constant count every run, which
> is the shape `compare_magnitudes` reads as healthy.
>
> It now walks one publication month per shard, from January of the earliest requested year
> to today. Measured reviewed volume per month in 2026:
>
> | Jan | Feb | Mar | Apr | May | Jun | Jul |
> |---:|---:|---:|---:|---:|---:|---:|
> | 491 | 765 | 1,639 | 1,583 | 1,701 | 1,494 | 1,278 |
>
> The worst month is 18 pages against a 40-page shard cap, so the cap became headroom, and
> a month that does exceed it is named in the health record rather than folded into one
> whole-feed count.
>
> **`type=reviewed` is now explicit, and the reason is a trap rather than a preference.**
> The endpoint's default population depends on whether `published` is present, which is
> undocumented and was measured:
>
> | request | population returned |
> |---|---|
> | `sort=published&direction=desc` | 100% reviewed |
> | the same plus `published=<range>` | 94% unreviewed |
>
> So the shard window that fixes the cap widens the population by itself. Over the 83-day
> window the old scan covered: 3,323 reviewed rows against 22,571 unreviewed, a sevenfold
> read for advisories that cannot be RBP by construction, since unreviewed advisories are
> GitHub's imports of already-PUBLISHED CVE records. All 371 rows `ghsa` contributed to the
> 2026-08-20 snapshot are reviewed and none are unreviewed.
>
> **`ghsa-repos` is a new feed, because raising the cap reaches none of what follows.** A
> repository advisory with no package ecosystem never enters `github/advisory-database`, so
> `GET /advisories` cannot return it at any cap, in any window, with any `type`. Measured
> against the 2026-08-20 snapshot: the 1,875 watchlisted repos yielded **1,030 CVE ids
> absent from the backlog entirely, 1,018 of them RESERVED** at the reservation oracle the
> same day. A 150-id sample of those was probed against the global endpoint and **150 of
> 150 were absent from it**. One worked example, so the claim is checkable rather than
> statistical: CVE-2026-12521 is public as `zephyrproject-rtos/zephyr`
> GHSA-g5v9-xmfp-7gxm with a full technical writeup, 404 at `/advisories/GHSA-g5v9-xmfp-7gxm`,
> and RESERVED at MITRE.
>
> Cost, on the scorecard's terms. A cold sweep of 1,875 repos is 164s and about 1,900
> requests; a warm sweep is 136s and 4 requests, because the poll is conditional and a 304
> does not decrement the rate limit (measured). Wall clock is the real cost here, not quota.
>
> **The state file is a cache and not durable state, which is the opposite of the obvious
> choice.** It holds CVE ids by construction: every id every provider has ever referenced,
> a far larger set than the site publishes and one nothing has validated as publishable.
> The data branch is public and carries only what `publish.ALLOWED_ROOT` names, so
> committing this there would publish a list the site never decided to publish. Counts,
> never identifiers. Scrubbing the staged copy is not an escape either, because the feed
> reads its rows back from that file and a scrubbed copy would permanently drop those rows
> on the next 304. The cost, stated: an
> evicted cache is a cold start spanning two runs, disclosed as `CAPPED` with the repo
> counts and the resume point rather than as a quiet shrink.
>
> **What this feed deliberately does NOT do.** It is not in `clock.OWNER_FEEDS`, so none of
> its rows become MUST. The note there records that restoring GitHub as an owner feed needs
> an advisory attributed to an org rather than to GitHub-the-database, which this feed does
> supply structurally, and a way to resolve that org to the CNA owning the id, which
> nothing here does. It also collapses to the `github` origin in `report._ORIGIN`, so a row
> carried by both GitHub feeds counts as one independent source rather than two.

---

## 4. The expansion, in tiers, with what each is worth

Yields below marked **measured** were computed against the corpus and the pinned roster
on 2026-08-22. Yields marked *estimate* are upper bounds from CNA volume and are exactly
the kind of number this plan exists to stop trusting; they get a scorecard before they get
a merge.

### Tier 0: no new feed code, but three prerequisites

**Promote `csaf` and `msrc` into the weekly profile.** They are written, tested, and
already run in `deep`. The gate is measured on `weekly`, so `siemens`, `redhat`'s CSAF
channel, `microsoft`, `ABB`, `Schneider`, `Huawei`, `Nozomi`, `SICK`, `KUNBUS`,
`Stackable`, `Open-Xchange`, `Cisco` and `SUSE` are all outside the measured profile
today. The BSI aggregator was fetched live: it lists **14 providers**, of which roughly 10
are CNAs.

**Measured live, 2026-08-22.** Both were run against 2025-2026:

```
msrc   10,516 ids     5.8s     +1 new CNA   (google_android)
csaf    3,401 ids   135.8s    +12 new CNAs
```

The 12 from CSAF are `ABB`, `CERTVDE`, `CyberDanube`, `PTC`, `Rockwell`, `SICK_AG`,
`TPLink`, `fortinet`, `jci`, `palo_alto`, `schneider`, `siemens`. **Tier 0 is +13 CNAs,
21.7% to 24.1% of roster, for 142 seconds of runtime.** That is the best ratio anywhere in
this document and it requires no new code.

Note what the run also exposed, none of which was visible from the config: **Cisco returns
403**, and **SUSE, Huawei and `www.sick.com` each returned zero advisories in scope**.
Four of the 17 discovered providers contribute nothing, and one is a duplicate host of a
provider that works. The provider list has never been validated against what it actually
yields, and `feedlab` scorecards are how that stops being true.

> **CORRECTION 2026-08-26. Three of those four zeroes were our bugs, not quiet vendors.**
> This is the paragraph that shows why "validated against what it actually yields" had to
> mean reading the providers, not reading the log.
>
> - **SUSE was never empty.** `_csaf_directory_entries` stopped at the first
>   out-of-window row of `changes.csv`, assuming the file is newest-first. SUSE's is
>   ascending: its first row is dated 2024-08-21, so the loop exited on line **one of
>   41,038** and 14,486 in-scope advisories were dropped. The health line then published
>   that as a fact about SUSE. Its last row is dated 2014, so neither end of that file
>   can be trusted; every row is now read, filtered and sorted.
> - **`www.sick.com` was never empty.** It is `sick.com` after a 301, the same provider
>   reached twice. `empty` was computed from rows *gained* against a `seen` set shared
>   across providers, so the second pass scored zero and was published as a vendor with
>   nothing to say. Corroboration is what this site measures; counting it as silence is
>   backwards.
> - **Huawei is genuinely unreadable**, and the "capped 12/121 directories" warning was
>   still wrong. All 121 directories answer `204 No Content`, so the cap cost nothing and
>   the warning sent readers looking for 109 directories of advisories that do not exist.
>   The cap is now claimed only where the provider had readable advisories.
>
> Only `www.innomic.com` was what the log said it was: one advisory, no in-scope CVE.
>
> **And the cap was being spent on the wrong advisories.** `changes.csv` timestamps are
> LAST-MODIFIED, not published. Cisco's most recently touched advisory sits in its **2021**
> directory, a routine revision carrying five-year-old CVE ids, so ordering on the
> timestamp spent the 120-advisory budget on revisions. Honouring the year in the
> advisory's own path, which is how the `index.txt` fallback already selects, at the same
> cap: Cisco **73 to 194** in-scope CVEs, Red Hat **242 to 261**. Checked at set level
> rather than by count, because a bigger number is not the same as a superset: the
> timestamp ordering found **zero** CVEs the path ordering misses, on either provider.

**The gate must be measured on the profile the cron actually runs**, which is condition 1
of the launch checklist, so the fix was never "measure `deep` and run `weekly`". Prefer a
second `schedule:` entry selecting `deep` from `github.event.schedule` over widening
`weekly`, so the two slowest adapters do not enter every six-hourly tick and every docs
commit.

#### Tier 0 is not free, and this is the part the first draft got wrong

The panel accepted the measurement and rejected the sequencing. Promoting CSAF lands ICS
and OT rows, which are the most consequential population on the site, and three defects
are waiting for them. Two were verified directly in the code:

- **A CSAF row links to a page that disproves it.** `report._u` (report.py:53-74) has
  branches for nine sources and none for `csaf`. `csaf` is in the fallthrough tuple at
  line 76, but `_u("csaf")` returns `""`, so every CSAF row takes the last-resort URL,
  `https://www.cve.org/CVERecord?id=<id>`, which renders **nothing** for a RESERVED ID.
  The site would publish an ICS row whose only evidence link is a blank page. `feeds.py`
  already captures the publisher and tracking id, so the branch is available, not absent.
- ~~**Every CSAF provider collapses to one origin.**~~ `_ORIGIN` had no `csaf` key, so
  `_indep` mapped every provider to the single token `csaf`. Siemens and Schneider
  independently carrying the same row yielded `indep_sources: 1`, and the headline counted
  only rows with two or more independent origins, so CSAF's corroboration was discarded at
  exactly the moment it started mattering. It was fixed by keying the origin on the
  provider. **Closed a second time on 2026-08-27, by deletion:** the independent-origin
  count is gone, along with `_indep`, `_ORIGIN`, `indep_sources`, `single_origin` and
  `summary.corroborated`. It was a second headline, and the site publishes one. The finding
  is kept because it is the clearest example in this file of a feed-admissibility question
  that turned out to be a question about the headline instead.
- **Bulk-reporter naming and per-adapter instrumentation** (panel items 7 and 14) land
  first for the same reason.

So Tier 0's real cost is not 142 seconds. It is 142 seconds plus those fixes, and the
order is not negotiable: **land them before the promotion, or the first ICS rows arrive as
single-origin, uncheckable, coordinator-named claims with a dead evidence link.**

### Tier 1: ecosystems already reachable through a written adapter

**OSV currently reads 11 of 46 ecosystems.** All 46 were enumerated live and the extra 29
were downloaded and scored against the corpus. The result is the most useful measurement
in this document, and it is bad news:

| ecosystem | ids in scope | effective CNAs | **new** |
|---|---:|---:|---:|
| ~~GIT~~ | ~~31,366~~ **450** | ~~121~~ **10** | ~~+18~~ **+0** |
| Android | 622 | 11 | **+7** |
| Red Hat, SUSE, Rocky, AlmaLinux, Chainguard, Wolfi, openEuler, Mageia, TuxCare, Azure Linux, Bitnami, BellSoft, Maven, NuGet, Packagist, Hex, CRAN, Pub, Hackage, Julia, opam, VSCode, SwiftURL, GitHub Actions, Linux, Root, UVI | 47,000+ | up to 53 each | **0** |

**All 29 extra ecosystems together buy 25 CNAs. 21.7% to 26.3% of the roster, 31.5% to
38.3% of reachable.** Every distro ecosystem buys zero, because the distros are exactly
what the existing nine feeds already read. OSV breadth is nearly exhausted, and it is the
cheapest thing on this list.

Merge `GIT` and `Android` and the remaining 27 anyway, since the adapter exists and the
marginal cost is bandwidth, but **the 27 go in tagged `corroborating`** until they pass
the disclosure-lead backtest, and none of them are counted as progress.

> **CORRECTION 2026-08-27. This instruction was half executed and "bandwidth" was
> never measured, which is why the other half stalled.**
>
> The adapter reads **11 of 46**, not 6: the original six plus `Packagist`, `NuGet`,
> `Pub`, `Hex` and `Android`. `GIT` was correctly not merged. The remaining 27 were
> neither merged nor un-recommended, so this document carried a standing instruction
> that nobody could act on or close.
>
> The reason is in the word "bandwidth", which treats 35 ecosystems as one decision.
> Sizes fetched 2026-08-27, and they are not one decision at all:
>
> | | |
> |---|---|
> | GitHub Actions 99KB, SwiftURL 107KB, Hackage 51KB, opam 49KB, VSCode 21KB, CRAN 12KB, GSD 6KB, UVI 1KB | **346KB total** |
> | MinimOS 67MB, Linux 55MB, Chainguard 30MB, Wolfi 19MB, Root 14MB, Bitnami 9MB | **195MB total** |
>
> `osv` already pulls 305MB per run. The first group is 0.1% of that and is a tuple
> edit; the second is +64% for six distro-rebuild channels that are exactly the
> category measured at +0 CNAs above. **Split the instruction: merge the small
> eight behind a scorecard, and do not merge the large six on this evidence.**
>
> What was never measured for ANY of the 29 is the half this site is actually
> about. The table above is `cnas_new_effective`, admissibility test 1. Nobody had
> ever run `unpublished_n` on them, so "buys nothing" was established for coverage
> and unestablished for detection.
>
> **Scored and merged, same day.** The small eight were fetched as their own
> candidate rather than folded into `osv` and scored afterwards, so the numbers
> describe the decision being made:
>
> ```
> osv-small   58 ids, 6 not already seen, 0 marginal CNAs, 7 unpublished now
>             disclosure lead on 24 of 51 dated references, median 13d, max 97d
>             1.1s, 0.3 MB          VERDICT: corroborating
> ```
>
> Fails test 1, **clears test 2**, which section 2 says may be merged.
> `GitHub Actions`, `SwiftURL`, `Hackage` and `opam` are in. `VSCode`, `CRAN`,
> `GSD` and `UVI` returned zero in-scope ids and are recorded as measured-at-zero
> with the date rather than merged empty, so nobody re-probes them. Scorecard at
> `feedlab/osv-small.json`. It buys no coverage and is not counted as progress.
>
> **And the attempt found a bug worth more than the merge.** `feed_osv` built its
> URL by f-string with no encoding, so it could not fetch ANY ecosystem whose name
> contains a space: `GitHub Actions`, `Red Hat`, `Rocky Linux`, `Azure Linux`,
> `BellSoft Hardened Containers`. `urllib` raises before a request is made, so
> each would have been recorded as a hard FAILED. Three of the five are in the
> "remaining 27" this section told someone to merge, and the +0 measurement above
> reached them through a full-text probe over the archives, **not through the
> adapter** -- the same probe-and-adapter gap that made the GIT row wrong by its
> entire value, two rows up in the same table.

> ### CORRECTION, 2026-08-23. The GIT row above was wrong by its entire value.
>
> The 31,366 ids and +18 CNAs came from a full-text regex over the ecosystem's
> archive. **`feed_osv` returns 450 rows from GIT and +0 new CNAs**, because the
> adapter reads CVE *aliases* and GIT records carry their CVE references in other
> fields. The probe and the adapter were measuring different things, and only the
> adapter's number can be banked.
>
> **Tier 1 is +7, not +25.** All of it is Android. GIT is not merged.
>
> This is the second estimate in this document to be cancelled by measurement, and
> the first was cancelled in the opposite direction (the Android bulletin parser
> was unnecessary because OSV already carried it). Estimates here have now been
> wrong by their entire value in both directions, which is the case for section 3's
> harness rather than against it. **Every remaining figure in Tier 2 and Tier 3 is a
> probe, not an adapter measurement.**

> ### MERGED 2026-08-31. `ubuntu-osv`, because the publisher asked us to read it.
>
> The pre-announcement outreach of 2026-08-28 told the Ubuntu Security Team what this
> site reads and disclosed the 200-page cap on `cves.json`. Shafayat replied: use the
> OSV data feed instead of the web API, "which can be subject to change", because it
> is a "more stable interface" and "should also help with the completeness/page-cap
> issue you mentioned".
>
> That is the publisher answering the exact defect the site already wore on
> `/method`, so it was measured the same day rather than filed.
>
> | | ids | marginal CNAs | lead refs | unpublished now | cost |
> |---|---:|---:|---:|---:|---|
> | `ubuntu` (`cves.json`) | 3,994 | 3 | 20 | 102 | 1,070s, 355 MB, **5.2% of records read** |
> | `ubuntu-osv` (this) | 15,500 | **6** | **206** | **189** | **34s, 42 MB, whole window** |
>
> Verdict **detecting**, both admissibility tests cleared, scorecard at
> `feedlab/ubuntu-osv.json`. Stability 0.0% swing over two fetches.
>
> **The cost column is the headline and the cap is the reason.** `_ubuntu_reach`
> exists to say on every run that the tracker walk reads 4,000 of 76,753 records and
> reaches back 33 days against a window that opens 2025-01-01. This feed has no cap
> at all, because `osv/cve/` is sharded by year: the adapter selects `osv/cve/2025/`
> and `osv/cve/2026/` and the reach question stops existing. 42 MB replaces a
> 200-request walk against a host that was returning 503 to every `/security/`
> path on the afternoon this was written, while `security-metadata.canonical.com`
> served the whole tarball in 2.8 seconds.
>
> **AND THEN THE ENDPOINT PROVED THE POINT WHILE THE MERGE WAS BEING WRITTEN.**
>
> The baseline rebuild for this merge ran on the afternoon of 2026-08-31, and every
> `ubuntu.com/security/` path was answering 503, then timing out, for over an hour.
> Both Ubuntu feeds were in that one gather:
>
> ```
> [ubuntu]      80 rows, 750.2s, 31 MB   truncated: HTTP 504 at offset 80
> [ubuntu-osv]  15500 rows, 34.0s, 42 MB
> ```
>
> **The tracker returned 2% of its usual 3,994 rows after spending 750 seconds to
> find that out. The tarball returned all 15,500 in 34 seconds from a different
> host.** `compare_magnitudes` would have reported this correctly (a 98% drop) and
> the run would have gone degraded, which is the guard working; what the guard
> cannot do is get the rows back. On that run, `ubuntu-osv` is the only reason
> Ubuntu coverage exists at all.
>
> So the case for this feed is not only reach and cost. It is that the two sources
> sit behind different infrastructure, and this project has now watched the more
> expensive one fail on the same day its publisher recommended the other. That is
> a second, independent reason to keep both rather than to pick one, and it argues
> the opposite way from the cost argument in the open question below.
>
> **AND THE COST ARGUMENT IS WEAKER THAN THE TABLE ABOVE SAYS.** The endpoint came
> back the same evening and the rebuild that had cost 750s of failure completed in
> **93.1 seconds for 3,968 rows**, against the 1,070s recorded on 2026-08-27. Both
> are real; `feed_ubuntu`'s own docstring already says cold page latency on this
> endpoint ranges 1.25s to 30s, and this is that variance at feed scale. So the
> honest reading is that the walk costs somewhere between 1.5 and 18 minutes
> depending on the endpoint's mood, and **1,070s is the bad case rather than the
> price.** The REACH argument is untouched by this and is the one that matters:
> 5.2% of records and 33 days is a property of the 200-page cap, not of the
> weather.
>
> **Two traps, both of which this document has already been caught by once.**
>
> 1. **It is the GIT trap again.** Ubuntu's OSV records leave `aliases` **empty** and
>    carry the CVE id in `upstream` (verified 400/400 on a 2026 sample). So the
>    one-line change that looks like the whole job, adding `Ubuntu` to `feed_osv`'s
>    ecosystem tuple, returns **zero rows**, because `feed_osv` reads `aliases`. Same
>    shape as the GIT row above, caught this time by reading the publisher's
>    documented example before writing the config rather than after.
> 2. **It is not a superset, so it is not a replacement.** 1,273 of the tracker's
>    3,994 ids (**31.9%**) have no OSV record at all, because OSV covers supported
>    releases and the tracker triages every CVE it sees. Those 1,273 carry 39 RBP
>    candidates. A straight swap would have dropped rows while every count on the
>    page went up, which is the silent shrink this repository has already shipped
>    twice.
>
> **The open question, and it is a gate question rather than a rows question.** All 39
> of those RBP candidates are already sighted by another merged feed, so what the
> tracker uniquely contributes is *sightings*, and sightings feed `cnas_effective`,
> which is the launch gate. Whether 93s to 1,070s and 355 MB is worth that is answered by
> `feedlab audit` against a baseline containing both feeds, not by argument. **Both
> feeds run until it is answered.** Do not delete `feed_ubuntu` on the strength of
> the table above.
>
> ### CANONICAL ANSWERED THE OPEN QUESTION, 2026-09-01, and it moved two numbers.
>
> The reply asked Shafayat whether the non-overlap was scope or a bug here. The answer:
>
> > OSV data doesn't contain anything for EOL Ubuntu releases. Only recently OSV folks
> > added a way to properly do EOL [...] but even with that we wouldn't start publishing
> > data for already EOL releases.
>
> So the gap is **deliberate scope**, and it will not close. ESM releases *are* in the
> data (`Ubuntu:Pro:14.04:LTS` and `Ubuntu:Pro:16.04:LTS` both appear), so "EOL" here
> means past ESM as well.
>
> **THE 31.9% WAS INFLATED AND THE FIGURE QUOTED TO THEM WAS WRONG.** It compared a
> tracker fetch against a tarball snapshot taken 14 hours earlier, so it charged
> snapshot lag to scope. On the 2026-08-31 evening baseline the same subtraction gives
> **1,544 of 3,968, or 38.9%**, and the number moved purely because the tracker fetch
> got newer while the tarball did not. Neither figure separates the two causes. **Do not
> quote either as a scope measurement.**
>
> Verifying the split needs per-release status for a sample of the gap, and that needs
> `cves.json?q=`, which returned 503 to 25 of 30 queries and timed out on the other 5.
> **The one record that did come back is not an EOL case:** `CVE-2025-56798`, package
> `lime`, reads `jammy DNE, noble needs-triage, resolute needs-triage`. Noble is 24.04
> LTS, fully supported, and still absent from OSV. One sample refutes nothing, but it
> suggests untriaged records are a second component alongside EOL. **Unresolved, and
> blocked on the same endpoint as everything else here.**
>
> ### MEASURED 2026-09-08. The gap is neither EOL scope nor lag. It is "not-affected".
>
> Run while `cves.json?q=` was answering, then not: the first 15 queries came back in
> under a second, and 16 of the last 21 were 504s, so this is a 15-record sample and
> is labelled as one. Method and raw results are in the commit that added this block.
>
> **The gap itself, first, at the window the site actually reads.** Both feeds from the
> 2026-09-06 baseline, one gather, four years: `ubuntu` 3,993 ids, `ubuntu-osv` 26,294,
> **884 of the tracker's ids (22.1%) have no OSV record**, and 16 of the 884 are seen
> by no other feed in the profile. So the 31.9% and 38.9% above were both wrong in the
> same direction: two-year OSV against a four-year-ish tracker window, plus lag.
>
> **Lag is a small component and it drains.** 100 of the 884 (11.3%) were in the
> tarball two days later. The three sampled lag ids were all published 2026-09-04,
> two days before the baseline. That is the tarball's daily stamp doing what the
> section below says it does.
>
> **The rest is records that affect no Ubuntu release.** 12 of the 15 records read carry
> `not-affected` on every Ubuntu release listed (jammy, noble, resolute, focal, bionic,
> xenial, trusty in the sample) and `released` only on `upstream`; one carries no
> package at all. Chromium is typical: the tracker triages every CVE Chromium publishes
> and records that no Ubuntu package ships the affected code. There is nothing for an
> OSV record to say about such a CVE, so OSV does not say it, which is correct and is
> not the EOL scope Canonical described. **Zero of the 15 were EOL-only and zero were
> `needs-triage`-only**, and the one 2026-09-01 sample that suggested an untriaged
> component, `CVE-2025-56798`, is in the 2026-09-08 tarball under `Ubuntu:24.04:LTS`
> and `Ubuntu:26.04:LTS`. It was lag, of the ordinary kind, and there is no evidence
> left for an untriaged component.
>
> **What this settles.** The tracker's unique contribution over OSV is (a) sightings
> of CVEs no Ubuntu package is affected by, which are real evidence that the id is
> public, and (b) a two-day head start on the newest records. Both are sightings, not
> rows, and the audit above already priced sightings at zero marginal CNAs. The
> decision to keep `feed_ubuntu` (NEXT.md, Settled, 2026-09-08) rests on the 7 rows
> and the independent failure, not on this. **The figure to give Canonical is 22.1% at
> four years, dominated by not-affected records, with lag at about a tenth of it.**
>
> **The tarball is still daily.** `Last-Modified` 2026-09-08 06:00:02Z, checked at
> 14:57Z; the conversion repo committed `osv/cve` at 09:20Z and 14:31Z the same day and
> five to six times a day across 09-07. The ask in the unsent reply still stands.
>
> ### AND THE TARBALL IS THE STALER OF CANONICAL'S TWO OSV SOURCES.
>
> Measured 2026-09-01 12:09Z. `osv-all.tar.xz` was stamped **2026-08-31 05:41Z**, so
> **30.5 hours old**, against docs that describe it as "updated whenever changes to the
> vulnerability are made available". The `canonical/ubuntu-security-notices` git repo
> ran `CI Convert CVE to OSV` at **09:39Z the same morning**, and does so roughly every
> five to six hours.
>
> What the lag holds, measured by diffing `osv/cve` in that repo since the tarball's
> timestamp: **609 files changed, 301 of them new records, 588 in the 2025-2026 window.
> 293 new in-window ids, 202 of them unpublished or absent from the corpus.**
>
> **And zero of the 293 are unseen by the other thirteen feeds.** So the lag costs no
> rows today, only sightings, which is the same answer the tracker's own 31.9% got and
> for the same reason: this feed set is dense enough that no single Ubuntu source is
> uniquely load-bearing for rows. It is still worth asking Canonical to regenerate the
> tarball on the cadence the conversion already runs at, because "costs no rows" is a
> property of the other thirteen feeds rather than of this one, and the newest records
> are where RBP rows live.
>
> **Reading the git repo's delta instead of, or beside, the tarball is the obvious
> follow-up and is NOT scoped here.** It needs its own measurement: 3 commits and a
> file list is a handful of API calls, against 42 MB and 35s for the whole tarball.
>
> **And the tracker carries a second thing the feed table does not show.**
> `resolve_dates_ubuntu` dates held-back rows by name against `cves.json?q=`, which
> is the tracker's endpoint and not Canonical's tarball. Measured 2026-08-31, 1,215
> referenced ids had no date from any merged feed and `ubuntu-osv` now dates **1,085
> of them (89%)**, which is a large and free improvement to a pass that had a 600s
> budget. The remaining **130** are still reachable only by name, so removing
> `ubuntu` from the profile deletes that resolver along with the walk. Cost that in
> too, or the decision gets made against the wrong number.
>
> A third source exists and was rejected: OSV.dev's own `Ubuntu/all.zip` is **653 MB**
> against Canonical's 42 MB and was stamped four days older on the day both were
> fetched. The same lag is why `report._u` links `ubuntu-osv` rows to
> `ubuntu.com/security/<id>` rather than to the `osv.dev` record the adapter actually
> parsed: this feed can hold a record before osv.dev does, and the newest rows are
> exactly the RBP rows.

> ### MEASURED 2026-09-01. The distro `+0` above was an artefact. The conclusion survives.
>
> Shafayat of the Ubuntu Security Team, replying to the `ubuntu-osv` merge, pointed at
> **[ossf/osv-schema#249](https://github.com/ossf/osv-schema/issues/249)**. Reading it
> invalidates the third row of the table above and vindicates its bottom line, which is
> an uncomfortable combination and worth being precise about.
>
> **`upstream` is a ratified OSV field, not a Canonical quirk.** Issue 249 is closed,
> merged as PR #312. It exists for an **asymmetric** reference: the CVE covers more than
> the distro record does, so `aliases`, which asserts that two records affect a
> component identically, would be *wrong* for a distro to use. Red Hat and SUSE both
> said in the thread that the field suits them. Canonical said plainly they do not
> expect to adopt `aliases`. This is settled behaviour to read, not a gap to wait out.
>
> **`feed_osv` reads `aliases`. Measured across the five distro ecosystems that also
> have a dedicated feed here, in-scope CVE ids by field:**
>
> | ecosystem | via `aliases` | via `upstream` | via `related` |
> |---|---:|---:|---:|
> | Red Hat | **0** | 3,140 | 0 |
> | SUSE | **0** | 6,833 | 6,833 |
> | Rocky Linux | **0** | 2,120 | 3 |
> | AlmaLinux | **0** | 0 | 2,116 |
> | Alpine | **0** | 899 | 0 |
>
> **Zero, every one of them.** So "every distro ecosystem contributes ZERO new CNAs,
> because the distros are exactly what the other nine feeds already read" was measured
> through an adapter that could not read a single CVE id out of any of them. The stated
> reason was never tested. This is the GIT trap for the **third** time in this document.
>
> **So it was measured properly, on the eight ecosystems with no dedicated feed here,
> reading `aliases` + `upstream` + `related` against the 14-feed baseline:**
>
> | ecosystem | records | in-scope CVEs | via `aliases` | not in baseline | RBP candidates |
> |---|---:|---:|---:|---:|---:|
> | Chainguard | 43,737 | 6,221 | 0 | 27 | 32 |
> | Wolfi | 24,005 | 5,008 | 0 | 7 | 24 |
> | openEuler | 8,258 | 4,792 | 0 | 8 | 40 |
> | Mageia | 6,133 | 3,898 | 0 | 11 | 30 |
> | Azure Linux | 15,458 | 4,688 | 0 | 25 | 52 |
> | Bitnami | 9,110 | 2,334 | **2,334** | 210 | 0 |
> | MinimOS | 132,381 | 7,185 | 0 | 114 | 24 |
> | Root | 19,596 | 6,270 | 0 | 1 | 6 |
>
> **Union: 313 ids not in the baseline, of which 8 are unpublished or absent from the
> corpus.** For roughly 180 MB a run. The conclusion the broken measurement reached is
> the conclusion a correct one reaches: **not merged.** The distros really are what the
> other feeds already read, and now that is known rather than assumed.
>
> Three things fell out of doing it properly.
>
> **`Bitnami` is the exception that proves the field is the issue.** It is the one
> ecosystem in the table using `aliases`, so it is fully readable today, and it
> contributes 210 new ids and **zero** RBP candidates. A pure publication mirror. That
> is a real measurement of a real feed rather than an artefact, and it is why Bitnami
> should stay unmerged for a different reason from the other seven.
>
> **`GIT`'s `+0` is NOT an aliases artefact and the correction below stands.** Measured
> the same day: 525 in-scope ids via `aliases`, **0 via `upstream`, 0 via `related`**.
> The 31,366 the full-text probe found are CVE ids sitting in prose, not in any
> structured reference field. Nothing to recover.
>
> **`Root` publishes a synthetic id.** `ROOT-APP-NPM-CVE-2026-0000` carries
> `CVE-2026-0000` in `upstream`, summarised "CVE-2026-0000 in
> react-leaflet-heatmap-layer - Patched by Root". Sequence 0000 is never assigned, and
> it matches `^CVE-\d{4}-\d{4,}$`, so the shape guard in `verify` would pass it. What
> stops it is `classify`: the reservation lookup 404s and the id resolves `NOT_FOUND`,
> not `RESERVED`, so it can never become a row. **The guard works.** Worth recording
> because a fabricated id that looks exactly like an RBP is the single worst thing this
> site could publish, and the only thing between it and a page is one lookup.
>
> **What changed in the code is a guard, not the fix.** `feed_osv` still reads
> `aliases` only, because 313 ids for 180 MB is a decline by this document's own
> bandwidth standard. But it recorded `ok, 0 ids` for an archive it could not read,
> which is how this sat unseen, so a configured ecosystem yielding nothing in scope is
> now `FAILED` with the field named in the detail. `rows=` also moves from `added` to
> the ids the archive *held*: `added` is order-dependent because `seen` is shared across
> the loop and it understates every ecosystem after the first. `added` from the
> 2026-08-31 baseline against `found` re-measured 2026-09-01: SwiftURL 16 credited of
> 22 held, Hex 186 of 211, crates.io 366 of 384, GitHub Actions 20 of 23.
> `tests/test_osv_fields.py`.
>
> ### CORRECTION, same day. The `osv:Pub` example was wrong, and it cost an ecosystem.
>
> The first version of this section said `osv:Pub` recorded **+1** because earlier
> ecosystems had already supplied its ids, offered as the proof that `added` is
> order-dependent. **Pub holds 1 in-scope id.** 13 records in the whole archive, one
> aliasing an in-window CVE, `added` and `found` in agreement. The claim was wrong in
> the direction that flattered the change, which is the direction to distrust.
>
> The property is still real and the numbers above are the honest version of it. But
> re-measuring to fix a sentence turned up what the sentence had been hiding.
>
> **The new guard would have degraded the whole site on Pub's account.**
> `health_summary` collects FAILED entries without filtering on the colon, so a failed
> sub-fetch reaches `failures`, and `cli.degraded_state` marks the run degraded from
> that list. Pub's single id ageing out of the window puts *"This run is incomplete"*
> across every page, on behalf of a 13-record ecosystem. That is the furniture problem
> `record_feed`'s four states exist to avoid, arrived at from a third direction.
>
> **So `Pub` is un-configured, 2026-09-01**, which is the rule this file already
> applied to VSCode, CRAN, GSD and UVI at zero, applied one id later. Between losing
> 1 id of 45,895 and arming that banner, the id loses. Reversible: wanting Pub back
> means the guard needs a shape that can tell "too small to matter" from "could not be
> read", which this one deliberately cannot.
>
> `test_a_failed_ecosystem_part_degrades_the_whole_run` pins the mechanism, because the
> claim is about a function two modules from the guard.

**Tier 0 and Tier 1 together, measured through the adapters:** **+20 CNAs**, taking the
roster share from 21.7% to about 25.4% and the reachable share from 31.5% to about 37%.

That is the entire cheap half of the plan. Two days of work, no new parsers, and it stops
well short of the gate.

### Tier 2: aggregate feeds that are not OSV

Each carries multiple CNAs per fetch, which is what makes them worth writing.

| candidate | probe | carries | *estimate* |
|---|---|---|---|
| ~~**Android Security Bulletin**~~ | **cancelled, see below** | | **0** |
| ~~**Samsung Mobile SMR**~~ | **BUILT 2026-08-23** | SamsungMobile | **+1, measured** |
| ~~**Patchstack**~~ | **REFUSED 2026-09-09, see below.** The JSON route exists and carries no CVE ids; the detail pages do, and 0 of 32 are reserved | Patchstack (14,264 CVEs, the largest missing CNA on the roster), as `corroborating` only | **0** |
| ~~**WPScan**~~ | **REFUSED 2026-09-09, see below.** v3 and v4 live under `/wp-json/` and both 403; the public HTML trails publication by a median of 186 days | nothing: not one WPScan-assigned id in the newest 28 | **0** |
| **CSAF provider sweep** | probe `.well-known/csaf/` per vendor. Sampled: SonicWall **200**, Palo Alto **404**, Dell **403** | one CNA each, no parser each | +5 to +15 |
| **National CERT feeds** | CERT-FR **200**, TWCERT **200**, JVN **200**, CERT-VDE **200**, CISA ICS **200** | TR-CERT, twcert, CERTVDE, INCD, CERT-In, CIRCL, DIVD, JPCERT | +5 to +8 |
| ~~**GitLab advisory DB**~~ | **REJECTED 2026-08-27, see below** | | **0** |
| **Distro leftovers** (Oracle ELSA **200**, Rocky errata API **200**, Gentoo GLSA **200**) | all 200 | overlap with OSV distro ecosystems, which scored 0 new | likely 0, scorecard first |

> ### REJECTED 2026-08-27: the GitLab advisory database, for 17MB and no adapter.
>
> This row read "repo 200; mixed, overlaps GHSA heavily; unknown, likely low." It is
> now measured, and it is not low, it is **structurally zero**.
>
> ```
> archive             17.1 MB        advisory files      51,818
> distinct CVE ids    31,396         in window           13,211
> files citing a GHSA 41,656 (80.4%) newest pubdate      2026-07-28
> ecosystems          npm, maven, packagist, pypi, go, nuget, cargo, gem, conan, swift, pub
> ```
>
> Two facts, and the second is permanent. 80% of the advisories are GHSA
> re-publications and every ecosystem present is one OSV already covers. Then the
> repository's own `.gitlab-ci.yml`:
>
>     yq -N 'select((now | to_unix) - (.pubdate | to_unix) > 30*24*3600) | filename'
>
> **The community mirror syncs only advisories older than 30 days, by design.** The
> newest `pubdate` in the archive is 2026-07-28, exactly 30 days before the fetch.
>
> A feed with a mandated 30-day publication lag cannot clear admissibility test 2 at
> any effort: by the time it carries a reference, the ID has had a month to be
> published. It is not a weak detector, it is structurally incapable of being one,
> which is precisely what section 2 was written to catch.
>
> Cost of establishing this: one download and reading someone else's CI file. Cost
> of the alternative: a YAML parser over 51,818 files and a scorecard to find out
> the same thing. **Fourth estimate in this document cancelled by measurement**, and
> the first cancelled by reading a third party's build config rather than its data.

> ### RE-PROBED 2026-08-27: the two national CERTs this plan recommends do not have the routes it assumed.
>
> This document recommended buying gate margin by targeting TWCERT and TR-CERT, the
> two national CERTs that probed 200 on their own advisory sites, on an estimate of
> two CNAs for two days' work. Both 200s were re-checked:
>
> | | |
> |---|---|
> | `twcert.org.tw/tw/lp-132-1.html` | 200, 30KB of HTML, Traditional Chinese listing page |
> | `twcert.org.tw/en/lp-132-1.html` | **302**, no English locale at that path |
> | `twcert.org.tw/{tw,en}/rss-100.xml` | **404** both locales |
> | `usom.gov.tr/` | 200, 7,091 bytes |
> | `usom.gov.tr/bildirim` | 200, **7,091 bytes** |
> | `usom.gov.tr/rss.xml` | 200, **7,091 bytes**, `Content-Type: text/html` |
>
> **TR-CERT serves the same 7,091-byte HTML document at every path tried, including
> `/rss.xml`.** There is no machine-readable route behind that 200. TWCERT has a real
> listing page and no feed, so it is an HTML scrape against a Chinese-locale CMS with
> pagination, which is the same family as the Android bulletin parser this document
> cancelled for fragility.
>
> This document's own CSAF probe already recorded `dell`, `TR-CERT`, `HCL` and
> `juniper` as "200 but not CSAF (an HTML error page)". The national-CERT row still
> counted TR-CERT's 200 as a positive signal. **It is the same 200.** A status code
> is not a feed, and this table has now been wrong about that twice.
>
> Also re-probed, since they shared the row: JVN RDF 200 (17KB, real RDF), MyJVN
> `getVulnOverviewList` 200 (86KB, real XML), CERT-FR `/avis/feed/` 200 (22KB, real
> XML). All three are genuine machine-readable feeds. JVN and MyJVN map to `jpcert`,
> already effective at 12 sightings; CERT-FR maps to ANSSI, which appears nowhere in
> the top-50 miss list. Real feeds, no established marginal CNA, and each would still
> need a scorecard to claim one.
>
> **Two days is not the cost of TWCERT and TR-CERT.** Re-cost them, or pick a
> different pair. And note the cheaper thing this comparison surfaced: `dell`,
> `TR-CERT` and `sap` are each ONE sighting short of the floor rather than unsighted,
> so two more sightings apiece is worth three parsers. `python -m rbp.feedlab
> near-floor` reports it.

> ### MEASURED 2026-09-05. The national-CERT row was dismissed on the wrong arithmetic, and re-running it finds three feeds worth 29 CNAs.
>
> The re-probe above closed the national CERTs with: *"JVN and MyJVN map to `jpcert`,
> already effective at 12 sightings; CERT-FR maps to ANSSI, which appears nowhere in
> the top-50 miss list."*
>
> **That sentence prices a feed at the CNA that publishes it. The site does not
> count feeds that way.** `coverage.compute` credits a sighting to
> `assigner[cve_id]`, the CNA that owns the referenced ID, and never to the feed
> that carried the reference. A coordinator feed is therefore an AGGREGATE feed:
> one fetch of JVN credits Toshiba, NEC, Canon and Hitachi, none of which is
> jpcert. Every merged feed here already works this way. `debian` is not merged
> for the `debian` CNA.
>
> This is the same shape as the GIT trap and the `+0` distro row: an estimate
> reached by reasoning about a feed rather than by running its ids through the
> arithmetic that actually scores it. Scorecards in `feedlab/_candidates.json`.
>
> **Measured against the 2026-08-31 baseline (14 feeds, 45,895 ids, 183 effective
> roster CNAs), reading each source's STRUCTURED id field, not a full-text regex:**
>
> | candidate | in-window ids | marginal CNAs | lead / dated | absent | cold cost | verdict |
> |---|---:|---:|---|---:|---|---|
> | `csaf:ncsc-nl` | 12,730 | **+18** | 621 / 15,260 | 142 | 87.6s, 111.7 MB, 1,030 advisories | detecting |
> | `jvn` | 1,525 | **+9** | 376 / 1,631 | 14 | 80.2s, 5.3 MB, 585 requests | detecting |
> | `csaf:trendmicro` | 27 | **+1** | 17 / 29 | 0 | 1.4s, 0.1 MB, 7 advisories | detecting |
> | `euvd` | 11,599 | +16 | **0 / 9,066** | 2,934 | 127.2s, 23.6 MB, 12,000 of 386,041 records | **mirror, see below** |
>
> **The three detecting sources take `cnas_effective` from 183 to 212 and the gate
> from 45/50 to 47/50.** They clear two of the five remaining top-50 misses,
> `qnap` and `juniper`, both from NCSC-NL. The union is worth more than the parts:
> `ASUS`, `Xerox`, `synology` and `symantec` cross the floor only when the sources
> are combined, because each supplies one or two sightings of them.
>
> **`csaf:ncsc-nl` and `csaf:trendmicro` need no adapter.** Both serve valid
> provider metadata at the well-known path and a readable directory behind it, so
> each is one `CSAF_PROVIDERS` line. NCSC-NL's 87.6s cold sweep fits inside
> `CSAF_PROVIDER_BUDGET_S` (300) and is incremental afterwards. It is a coordinator
> with 1,030 advisories spanning 2024 to 2026, refreshed the day before this was
> written. Twenty national-CERT hosts were probed at the well-known path and it is
> the only one that answers with CSAF: CERT-FR, CERT-AT, CERT-PL, NCSC-FI, CCB,
> CERT-BE, CERT-SE, NCSC-UK, JPCERT, CERT/CC, DIVD, CIRCL, ENISA, cyber.gc.ca,
> cyber.gov.au and CSA Singapore do not. CISA and BSI CERT-Bund do, and both are
> already configured.
>
> **`jvn` needs an adapter and it is a small one.** The English yearly RDFs
> (`/en/rss/years/jvndb_<year>.rdf`) list the JVN-COORDINATED advisories only,
> 582 across 2024 to 2026, against 29,231 in the Japanese feed for 2024 alone,
> which is the iPedia mirror of NVD and is not what this buys. Each advisory then
> needs one `getVulnDetailInfo` call. It is the best DETECTOR of the four:
> 23.1% of its dated references lead publication, median 4 days, and 8 of the 14
> ids absent from the corpus were RESERVED at the live oracle.
>
> ### EUVD LOOKS LIKE THE BIGGEST WIN ON THIS TABLE AND IS THE ONE TO REFUSE.
>
> ENISA's European Vulnerability Database is a real, free, structured API
> (`euvdservices.enisa.europa.eu/api/search`), it carries the CVE id in `aliases`
> and the CNA in `assigner`, and 12,000 records reach 16 marginal CNAs including
> **`TR-CERT` and `twcert`, two of the three top-50 misses the other candidates do
> not clear**. On CNA count alone it is the best row in this document since Tier 0.
>
> **It has zero disclosure lead on 9,066 dated references.** Not a low rate. Zero.
> Its `datePublished` is the EUVD record's own date and it trails the CVE record
> every single time.
>
> That left `unpublished_n` = 2,934 as its only route through admissibility test 2,
> and this is where the corpus's own shape has to be said out loud: **the bulk
> download holds PUBLISHED and REJECTED records only**, 383,929 of them with no
> RESERVED among them, so `unpublished_n` is really `absent_from_corpus`, and the
> corpus is dated 2026-08-20 while this probe ran on 09-05. Sixteen days of
> ordinary publication lag arrive counted as detection.
>
> So all three candidates had their absent ids sampled against the live
> reservation oracle, which is the only thing that separates the two:
>
> | | sampled | RESERVED now | PUBLISHED now |
> |---|---:|---:|---:|
> | `csaf:ncsc-nl` | 60 | **11** | 48 (+1 REJECTED) |
> | `jvn` | 14 | **8** | 6 |
> | `euvd` | 60 | **0** | **60** |
>
> **60 of 60. EUVD is a publication mirror**, and section 2's rule is that it may
> be merged, tagged `corroborating`, and excluded from the coverage numerator. Its
> 16 CNAs then count for nothing at the gate, `TR-CERT` and `twcert` included. A
> version of this table that ignored the rule would read 49/50; that number is the
> one to distrust, and it is written here only so nobody arrives at it later and
> thinks it was missed.
>
> Whether to merge it as `corroborating` anyway is a real question and is not
> answered here. Against: no incremental route was found, `api/search` is not
> date-ordered, and covering the window means roughly 150,000 records and 1,500
> requests for rows that corroborate. For: it is the only source measured here
> that references `TR-CERT` and `twcert` at all.
>
> **Three traps, recorded because each cost time and each would cost it again.**
>
> 1. **MyJVN answers 200 with the failure inside the document.** `vulnId` takes
>    one id, and a comma-separated list returns HTTP 200, a well-formed
>    `VULDEF-Document`, and `retCd="1" errCd="VD01020607"` in a `status:Status`
>    element. The first pass batched ten ids per call, parsed 0 CVE ids from 59
>    batches, and recorded that as a feed with nothing in it. Read the document,
>    not the status code. This repository's own note is "read the log rather than
>    the exit status" and this is the same error one layer down.
> 2. **JVN's RDF is the GIT trap again, and it happens to be harmless.** The CVE
>    ids in `jvndb.rdf` sit inside HTML-escaped prose in `<description>`, not in
>    any structured field: a full-text regex over the yearly RDFs finds 1,572 ids
>    and `<sec:identifier>` finds JVNDB ids only. The structured route through
>    `getVulnDetailInfo` returns 1,564, so the two agree here and the probe can be
>    banked. **It agrees by luck rather than by construction**, and the 8-id gap is
>    the part a full-text probe would have over-claimed.
> 3. **A 200 is still not a feed.** 103 well-known CSAF paths were probed and
>    exactly two new providers came back: NCSC-NL and Trend Micro. **Eleven
>    answered 200 with a non-CSAF body**, all of them HTML: `www.dell.com`
>    (335 KB of it), `www.asus.com`, `www.ncsc.fi`, `www.baxter.com`,
>    `www.cert.ssi.gouv.fr`, `support.hp.com`, `euvd.enisa.europa.eu`,
>    `www.arista.com`, `publisher.hitachienergy.com`, `security.netapp.com`,
>    `my.f5.com`. This table has now been wrong about a bare 200 three times.
>
> **What is NOT established.** None of these has a `stability` figure, because that
> needs three fetches 24 hours apart. None has been through `feedlab score`, which
> is what puts a scorecard on the standard footing; `_candidates.json` carries the
> same fields computed by the same functions, but through a probe rather than
> through an adapter, and this document's own history says that gap is where the
> value goes. The JVN adapter does not exist. Nothing here is merged.
>
> **The residual gap, after the three detecting sources, in volume order:**
> `TR-CERT` (534), `huawei` (444, CLOSED, see the block comment in `feeds.py`),
> `twcert` (431), `OpenHarmony` (133), `INCD` (122), `SEC-VLab` (118), `CERT-In`
> (103), `OpenText` (101), `Acronis` (90, MERGED 2026-09-16, and a reader
> reported the id that prompted it before this table's ordering reached it),
> `Silabs` (78). The two Turkish and
> Taiwanese CERTs remain unreachable by any route probed: `usom.gov.tr` still
> serves the same 7,091-byte HTML document at `/rss.xml`, and every
> `twcert.org.tw` path now fails TLS verification outright rather than returning
> the Chinese-locale HTML it returned in August.

> ### MERGED 2026-09-06. All three detecting candidates, and the probe was wrong about two things in opposite directions.
>
> `csaf:ncsc-nl`, `csaf:trendmicro` and `jvn` are in the profile. `euvd` is not, and
> the refusal above stands unchanged. Baseline rebuilt over all fifteen feeds
> (`feedlab/_baseline.json`), `feedlab/jvn.json` written by `feedlab score`,
> `feedlab/csaf.json` re-scored offline against the other fourteen.
>
> **What it actually bought, measured rather than predicted:**
>
> | | pre-merge, 14 feeds | post-merge, 15 feeds |
> |---|---:|---:|
> | ids | 45,895 | 51,070 |
> | `cnas_sighted` | 232 | 259 |
> | `cnas_effective` | 183 | **208** |
> | top-50 at the sighting floor | 44 / 50 | **46 / 50** |
> | gate margin | +4 | **+6** |
>
> The two that crossed are `qnap` and `juniper`, which is exactly what the table
> above predicted, both from NCSC-NL. `TR-CERT`, `huawei`, `@huntrdev` and `twcert`
> remain the top-50 misses.
>
> **Both figures are computed the same way**, offline from each recorded baseline
> through `coverage.compute` and `site._gate_status` against the 2026-08-20 corpus,
> so the delta is like-for-like. A live `cli run` reads a fresher corpus and will
> not reproduce these exactly; the delta is the claim here, not the absolute.
>
> **AND THE FIRST LIVE RUN DID NOT REPRODUCE THEM, BY A LOT.** Run `34056560707`,
> `source_commit 3a9cf9a`, the push build of this merge:
>
> | | offline, 2-year baseline | live run, 4-year gather |
> |---|---:|---:|
> | `cnas_sighted` | 259 | 305 |
> | `cnas_effective` | 208 | **263** |
> | top-50 at the floor | 46 / 50 | **49 / 50** |
> | top-50 misses | TR-CERT, huawei, @huntrdev, twcert | **huawei alone** |
>
> All fifteen feeds returned `ok` except `ubuntu`, `capped` on its standing
> configured cap, and `[jvn] 1968` against the scorecard's 1,117.
>
> **The gap is the window, not the feeds**, and the correction below is the whole
> explanation: the offline figures were computed on a 2-year baseline and the
> pipeline gathers 4. `TR-CERT` and `twcert` crossing the floor live is the part
> worth noticing, because the block above spends four paragraphs on their being
> unreachable by any route probed. They were reachable by reading more years of the
> feeds already merged. **Do not read this as euvd being needed for them.**
>
> **THE PROBE AND THE ADAPTER DISAGREE ON `jvn`, 9 MARGINAL CNAS AGAINST 6, AND
> THE WINDOW IS WHY.** The probe scored it over 2024-2026 and `feedlab score` over
> 2025-2026, so `ESET`, `Toshiba` and `Panasonic_Holdings_Corporation` cross the
> floor in one and not the other, and `in_window_ids` reads 1,525 against 1,117.
>
> > **CORRECTION, 2026-09-06, written the same day and after the merge deployed.**
> > This block first said the probe had read `coverage_years` "and not the years
> > the pipeline gathers", and called the probe over-counted. **That is backwards,
> > and the number to distrust is the 6.**
> >
> > `coverage.WINDOW_YEARS` became 4 on 2026-09-05, one day before this merge, and
> > `a6332c0` UNIFIED the two windows: `cli.run` now gathers
> > `coverage.window(year)` and so does `feedlab.coverage_years`. The pipeline
> > gathers **2023, 2024, 2025 and 2026**. The first live run of this merge says so
> > in its own header and returned `[jvn] 1968 referenced IDs in scope, 2023-01-06
> > to 2026-09-04` against the adapter scorecard's 1,117.
> >
> > So the probe's three years were CLOSER to the pipeline than the scorecard's
> > two, and 6 understates `jvn` rather than 9 overstating it. Neither figure is
> > the live one.
> >
> > What is actually broken is the harness: `feedlab`'s three `--years` defaults
> > are still the literal `"2025,2026"` and
> > `test_the_baseline_gathers_the_years_the_pipeline_gathers` still asserts
> > `{now, now - 1}`, neither updated when the window became four. The test passes
> > because the baseline was built with the stale default, so it pins the wrong
> > invariant rather than catching it. **Every committed scorecard, this merge's
> > two included, is measured over two years while the pipeline reads four.**
> > Fixed the same day: the three `--years` defaults derive from
> > `coverage.window()` now, and the baseline was rebuilt at four years.
> >
> > The lesson survives its own correction, one layer up: this document reasoned
> > about which window was which instead of reading what the pipeline printed, and
> > the live log settled in one line what two paragraphs had got wrong.
>
> **THE PROBE UNDER-COUNTED THE COST SAVING, AND THE ADAPTER IS 2 REQUESTS RATHER
> THAN 585.** The 585-request design followed from trap 2 above: the CVE ids are in
> HTML-escaped prose with no structured field. That is true of `<sec:identifier>`
> and false of the item as a whole. Every item also carries
> `<sec:references source="CVE" id="CVE-...">`, typed and structured, which is the
> field `feed_jvn` reads.
>
> Verified against `getVulnDetailInfo` before the calls were dropped, because
> reasoning about a feed instead of running it is this document's own documented
> failure mode: **on 30 advisories sampled across the three years the two CVE sets
> agreed 30 times out of 30**, and the dates agreed 29 times, the exception
> differing by one day in the direction that makes a row look older. Measured cost
> is now **25.0s and 0.9 MB over two requests**, against 80.2s and 585.
>
> The full-text route stays refused and the reason is sharper than "it agrees by
> luck": over the three yearly documents a regex finds 1,580 ids against the
> structured 1,573, and the seven extra are prose mentions of related or superseded
> work including one malformed id. Narrower is the direction this project wants.
>
> **The two CSAF lines, attributed exactly.** `feed_csaf` dedupes across providers
> and the baseline stores no `source_ref`, so the two new providers were attributed
> from `data/csaf_state.json`, which is keyed by provider host, and scored against
> the pre-merge baseline with feedlab's own functions:
>
> | provider | advisories | in-window ids | new effective CNAs | lead / dated | unpublished |
> |---|---:|---:|---:|---|---:|
> | `advisories.ncsc.nl` | 746 | 9,407 | **13** | 294 / 9,273 | 130 |
> | `www.trendmicro.com` | 7 | 27 | 1 | 17 / 27 | 0 |
> | union | 753 | 9,425 | **13** | 304 / 9,291 | 130 |
>
> The 13: `Arista`, `BT`, `CIRCL`, `ESET`, `Hanwha_Vision`, `Moxa`, `N-able`,
> `NCSC-NL`, `Zohocorp`, `juniper`, `netapp`, `qnap`, `trendmicro`. The table above
> predicted 18 for NCSC-NL and the same window error accounts for the gap.
>
> **Trend Micro's one CNA is Trend Micro, and NCSC-NL already supplies it.** Its
> marginal contribution to the effective set is zero, and it is kept anyway: 1.4s
> and 27 ids for the vendor's OWN channel, which is the only thing that can ever
> distinguish self-disclosure from a coordinator reporting on it. That is a
> different question from the gate and the gate is not the only question here. Said
> out loud because "13 either way" is what the union row reads, and a reader
> checking whether the line earns its place should not have to rediscover why.
>
> **NEITHER HOST WAS ALREADY BEING READ, and that was checked before the lines went
> in.** The SICK duplicate cost two contradictory rows on a public page and 120
> duplicate fetches a run, because a configured line named a publisher the BSI
> aggregator already supplied. `data/csaf_state.json` from the pre-merge run lists
> the sixteen hosts actually read and neither `advisories.ncsc.nl` nor
> `www.trendmicro.com` is among them. It is eighteen now.
>
> **`csaf`'s `stability` now reads a 29.3% swing and it is not volatility.** The two
> recorded fetches are 22,334 ids over sixteen providers and 31,598 over eighteen,
> so the swing is the config change and not the feed moving under us. Read it the
> way NEXT.md says to read `ubuntu`'s 98%: real, recorded, and not a shrink
> baseline. The first fetch after this one is the first comparable pair.
>
> **NCSC-NL is now the second-largest thing `csaf` reads** (9,407 in scope, behind
> `wid.cert-bund.de`'s 24,203), so a single provider failing takes a visible bite
> out of the feed total. That is `compare_magnitudes` working as intended rather
> than a problem, but it changes what a csaf drop means: it is now more likely to
> be one provider than a systemic failure, and `/status` publishes the per-provider
> lines that tell them apart.
>
> **What is still NOT established, unchanged from the block above.** `jvn` has one
> recorded fetch, so its `stability` is null and will stay null until a second real
> gather. The other thirteen scorecards still describe the pre-jvn baseline;
> refreshing them is `feedlab audit`, which rewrites all fifteen and belongs in its
> own commit, as NEXT.md item 3a already says.

> ### MEASURED AND MERGED 2026-09-08. `zdi`, and the first feed admitted for detection rather than for coverage.
>
> **The question this expansion was built to answer has changed, and the numbers
> are what changed it.** Every tier above is sequenced by marginal CNA yield,
> because the launch gate was the binding constraint. It is not any more. The live
> run of 2026-09-08 (`ff1bdc8c4ce6`) stands at **49 of 50 top CNAs at the sighting
> floor**, and the one miss is `huawei`, which publishes a CSAF catalogue no
> unauthenticated client can read and is closed in `feeds.py`. The gate needs 40
> and has 49.
>
> So the reachable-but-unsighted set was re-derived against that run rather than
> against section 1's 2026-08-22 table: **120 roster CNAs, of which the largest
> after `huawei` (682) are `OpenHarmony` (159) and `CERT-In` (141), and every one
> of the remaining 117 published fewer than 100 CVEs in the window.** Section 1's
> "one CNA per parser" tail is now the whole of what is left on the coverage side,
> and section 5 prices it at 2 to 3 CNAs per working day. Coverage is no longer
> where the value is.
>
> **What the site is short of is ROWS**, and section 2's second admissibility test
> was always the one that measured them. Five sources were probed on that test,
> and the failures are kept whole below because the expensive mistake this document
> keeps making is re-probing a host it has already established is unreadable.
>
> | candidate | in-window ids | marginal CNAs | absent | RESERVED at the oracle | sole-source rows | cost | verdict |
> |---|---:|---:|---:|---|---:|---|---|
> | `zdi` | 4,299 | **+3** | 39 | **38 of 39 (97%)** | **24** | 4 requests, 17.2 MB, ~10s | **detecting** |
> | `certcc` | 299 | +0 | 16 | 13 of 16 (81%) | 13 | 210 requests, ~13s | redundant |
> | `CERT-In` | -- | -- | -- | -- | -- | no route | unreadable |
> | `OpenHarmony` | -- | -- | -- | -- | -- | no route | unreadable |
> | Wordfence | -- | -- | -- | -- | -- | authentication | unreadable |
>
> **The three unreadables, exactly, so they are not probed again.** `CERT-In` is
> the third-largest reachable miss on the roster (141 in window, 0 sighted) and
> serves no feed: `cert-in.org.in` answers 200 with a 447-byte HTML frame and there
> is no RSS or JSON route behind it, only PDF advisory pages. `OpenHarmony` (159,
> 0 sighted) is the same shape one layer along -- `openharmony.cn/security/bulletin`
> 404s, and the gitee and gitcode mirrors answer 200 with an HTML application
> shell, which is the "a 200 is still not a feed" trap this document has now been
> caught by four times. Wordfence Intelligence would be the largest WordPress
> source available, and its v2 endpoints are gone (410) while v3 requires an API
> key (401); an authenticated feed is a different decision from this one and is not
> taken here.
>
> `sole-source rows` is the number that decided this: reserved ids that appear in
> NO currently-merged feed, checked against the 2,359 rows the live run publishes.
> Against the per-feed sole-source counts section 2 recorded for the 2026-08-20
> snapshot (`osv` 42, `debian` 36, `alpine` 23, `redhat` 10, `ghsa` 5), **`zdi`
> arrives just above `alpine` as the site's third-largest detector, for four
> requests.**
>
> **`zdi` IS MERGED.** Scorecard in `feedlab/zdi.json`, verdict `detecting` on both
> tests: 4 marginal roster CNAs (`PaperCut`, `WDC_PSIRT`, `blackberry`, `bosch`)
> and 2,356 lead references. Adapter, tests and the four integration points are in
> the same diff. The count was 3 while the baseline row was 11 ids short; closing
> that added `blackberry`, and the paragraph below records both readings.
>
> **The lead figure is the one to read, and it is not close to anything else here.**
> The card puts it at **2,356 of 4,260 dated references leading publication,
> 55.31%, median 33 days, max 822.** The committed cards for comparison: `jvn`
> 33.6% at a 6-day median, `csaf:ncsc-nl` 4.07% at 8 days, `mozilla` 34 references
> in total. More than half of what this feed says was said before the CVE Record
> existed, and by a month.
>
> That is not a property of the format. It is the business model: ZDI buys
> vulnerabilities, reports them to the vendor, and publishes when its own
> disclosure timeline expires, whether or not a record exists. **A broker operating
> on a deadline produces reserved-but-public ids by construction.** Which is the
> mirror image of the euvd result two blocks up, and worth stating as the general
> rule this document did not have before: *ask what makes the source publish.* EUVD
> publishes because a record was published, so it can never lead. ZDI publishes
> because a clock ran out.
>
> | | sampled | RESERVED now | PUBLISHED now |
> |---|---:|---:|---:|
> | `zdi` | 39 (all of them) | **38** | 0 (+1 NOT_ALLOCATED) |
> | `csaf:ncsc-nl` | 60 | 11 | 48 |
> | `jvn` | 14 | 8 | 6 |
> | `euvd` | 60 | **0** | **60** |
>
> Note the sample is not a sample: all 39 absent ids were resolved, so there is no
> sampling error in the 97.4%.
>
> **THE ROUTE, AND THE TRAP IN IT.** `/advisories/published/` serves the CURRENT
> YEAR ONLY. A first pass read that one page, found 541 ids and 24 reserved, and
> would have covered a quarter of the window while looking complete. The year route
> is `/advisories/published/<year>/`, which is what the page's own year selector
> navigates to, back to 2005. Four requests cover the window.
>
> **THE RSS FEED CARRIES NO CVE ID.** `/rss/published/` is the obvious route and it
> is useless: no structured element, no id in the `<description>` prose, `<guid>` is
> the ZDI-CAN case number, and it holds only the latest 200 advisories.
> `/advisories/upcoming/` is worse and more tempting: 756 ZDI-CAN entries for
> undisclosed vulnerabilities and **zero** CVE ids among them. Both checked before
> the HTML parser was written, because reaching for a scraper while a feed exists is
> how the Android bulletin row below got cancelled.
>
> **THE GIT TRAP, A THIRD TIME, AND A FOURTH THING NOBODY HAD CHECKED.** A full-text
> regex over the four indexes finds 4,441 ids against the structured 4,425; the 16
> extras are related-advisory prose and page furniture. The structured route is each
> row's own `data-label="CVE"` cell.
>
> The fourth thing is the DATE. **209 of the 4,409 ids appear in more than one
> advisory and 94 carry more than one date** -- ZDI files one advisory per sink and
> re-publishes when a patch is incomplete, so `CVE-2023-36804` spans thirteen
> advisories from 2023-09-12 to 2023-12-15. Each index is ordered newest-first, so
> a plain `seen` set keeps the LATEST advisory of the EARLIEST year: a date chosen
> by two orderings nobody picked, understating how long the id has been public,
> which is the direction that matters because `public_date` feeds the 7-day buffer
> and the expectation clock. The adapter takes the minimum, which also makes the
> answer independent of the table's internal order.
>
> **VERIFIED AGAINST THE ADVISORY PAGES BEFORE THE INDEX WAS TRUSTED**, which is the
> check `feed_jvn` ran before dropping its 585 detail calls: on 12 rows sampled
> across the four years, the index's CVE id appeared on its own advisory page 12
> times out of 12, and so did the index's `Published` date.
>
> **THE ADVISORY COUNT AND THE ROW COUNT HAVE TO RECONCILE, AND MAKING THEM DO IT
> FOUND A DEFECT IN THIS ADAPTER.** 5,472 advisories, 328 with an empty CVE cell,
> and the first adapter returned 5,136 rows. 5,472 - 328 = 5,144, so eight rows
> were unaccounted for.
>
> They are cells holding SEVERAL ids. ZDI-25-730's CVE cell reads
> "CVE-2019-18935, CVE-2017-11317, CVE-2014-2217", and matching the whole cell
> against the id shape classified all eight as malformed and skipped the row, so
> **11 in-window ids were being dropped with nothing in the log -- one of them
> `CVE-2026-19911`, a reserved id no other feed references.** Splitting the cell is
> not the full-text route this feed refuses: the ids were put in the CVE column by
> the publisher, and prose stays refused. Three tests in `tests/test_zdi.py` hold
> it, including one asserting a cell of pure junk still trips the shape guard.
>
> Worth stating as a method rather than as a bug: the eight rows were found by
> arithmetic that did not add up, in a document whose whole argument is that every
> gap has a stated cause. The 328 were never the risk -- they were counted. The
> risk was the number nobody had subtracted.
>
> The 328 themselves are real. ZDI published, and no id was ever assigned: a
> genuine failure of the same system this site measures, and NOT an RBP, because
> there is no reserved id to be public about. Whether an advisory with no id is
> worth counting somewhere is a real question and is not answered here.
>
> **`feedlab/zdi.json` was re-scored live at 4,299 and then DELIBERATELY REPLACED
> by the audit card**, which is worth recording because the reason is not obvious
> and it is now a rule. Once `zdi` is IN the baseline, `feedlab score zdi` measures
> it as marginal to a set that already contains it: it reported "6 ids not already
> seen" and ONE marginal CNA against the audit's three, which is not a smaller
> estimate of the same thing but a different and meaningless quantity. `audit`
> computes leave-one-out and returns the names that match the independent
> measurement: the 3 (`PaperCut`, `WDC_PSIRT`, `bosch`) at 4,288, and 4 once the
> 11 ids landed, adding `blackberry`. **The merge-justifying figure has to come from
> `audit` once the baseline contains the feed; `score` is for candidates only.**
>
> **The baseline row was briefly 11 ids short of the adapter, and that is fixed
> rather than documented.** This block first recorded the shortfall as a deliberate
> compromise: the baseline was rebuilt before the multi-id fix landed, and closing
> it meant a second round of fetches on all sixteen third parties within the hour
> to move one row by 0.26%. That was the honest trade at the time and it was the
> wrong thing to accept, because the real problem was that the harness had no way
> to re-read ONE feed. `feedlab baseline --add` was built for the `certcc` merge an
> hour later (see its block below) and closed this for nine seconds. Both artefacts
> now read 4,299.
>
> **IT IS AN HTML TABLE ON SOMEONE ELSE'S MARKETING SITE.** That is the standing
> risk and it is the one this project has named as intolerable: a redesign gives a
> 200, zero rows, a smaller count and a green build. The adapter separates a fetch
> failure from a SHAPE failure and reports both -- a year that parses to no rows,
> and rows that parse with no CVE column -- so the log says which happened rather
> than publishing a quiet zero. `tests/test_zdi.py` asserts both, in both
> directions, and `feedlab/zdi.json` seeds the shrink baseline for the first two
> runs.
>
> **NOT AN OWNER FEED**, on the reasoning that excluded `ghsa`. ZDI is itself a CNA
> and 199 of the sightings here are its own ids, but the advisory carries no
> assigner, so its presence cannot separate "zdi assigned and disclosed this" from
> "ZDI is publishing about another CNA's id" -- the ambiguity that had Apple's own
> advisories scored as a third party's.
>
> **`certcc` is admissible and was MERGED the same day**, in the block below. It
> was left out of this diff only to keep it to one feed; its candidate card stays
> in `feedlab/_candidates.json` as the record of how it was scored before the
> merge.
>
> **What is NOT established.** `zdi` has one recorded fetch, so its `stability` is
> null and stays null until a second real gather 24 hours apart. And the pin this
> card is marginal to does not contain `zdi`, because the pin comes from the live
> site and the site cannot have run a feed that has not been merged; the figures are
> upper bounds by `live.rows_short`, `feedlab.PENDING_FIRST_RUN` declares it, and
> two guards in `tests/test_feedlab.py` force the declaration out on the first
> re-pin after the deploy. NEXT.md carries that as the open item.

> ### MEASURED AND MERGED 2026-09-08. `certcc`, and the first merge on the `redundant` verdict.
>
> **This feed adds ZERO roster CNAs and is merged anyway.** That is the whole
> point of it, and it is only defensible because section 2 wrote the rule down
> before there was a feed that needed it: a candidate is merged on marginal CNAs
> **or** on disclosure lead, and only `corroborating` -- clears test 1, FAILS test
> 2, a publication mirror -- leaves the coverage numerator. `certcc` is the
> opposite shape and its verdict is `redundant`, which is mergeable and stays in
> the numerator.
>
> `feedlab/certcc.json`, scored against the seventeen-feed baseline:
>
> | | |
> |---|---:|
> | in-window referenced ids | 299 |
> | marginal roster CNAs | **0** |
> | dated references leading publication | **56 (19.8%)**, median 8d, max 287d |
> | absent from the corpus | 16 |
> | RESERVED at the live oracle | 13 of 16 |
> | **RESERVED AND IN NO OTHER FEED** | **13** |
>
> **It is the best detector in the profile by RATE.** 13 sole-source rows off 299
> ids is 4.3%; `zdi` is 24 off 4,299, which is 0.6%, and the distro feeds are a
> fraction of that. It is a small feed whose rows are almost all interesting,
> which is a different and better reason to read a source than volume.
>
> **CONFIRMED BY THE FIRST LIVE RUN, 2026-09-08 at 21:53Z, and this is the check
> the harness exists to pass.** The run published 12 certcc-only rows against the
> predicted 13, and the sets agree exactly: no row appeared that the scorecard did
> not name. The thirteenth, `CVE-2026-6485`, is held by `min_age_days = 7` and
> nothing else. CERT/CC first referenced it the same day, so it is 0 days public,
> and it reads RESERVED at `cveawg.mitre.org` as this is written, which makes it a
> real row due on the site about 2026-09-15 rather than a figure that failed to
> land. A prediction of 13 that delivers 12 on the day, with the absence explained
> by a published constant, is the strongest reading this document has of a
> scorecard against the site. Read it from `/data/rbp.json`, filtering rows whose
> `sources` is `certcc` alone, and from `feeds.detail.certcc.rows_only` in
> `summary.json`; the run also recorded 299 ids, matching the scorecard exactly,
> which is the shrink guard's seed landing on the number it was given.
>
> The zero is not a defect and it is worth being precise about why: CERT/CC
> coordinates for vendors this site already reads several ways over, so its 26
> reached CNAs are all above the floor already. 205 of its sightings are ids
> CERT/CC assigned itself.
>
> **THIS IS ALSO THE FIRST TIME THE `redundant`/`corroborating` DISTINCTION HAS
> COST ANYTHING**, and it is the reason section 2's "CORRECTED 2026-09-06" block
> matters. Both verdicts were once the same word; `cli.run` read the verdict
> string, and `mozilla`, `samsung` and `ubuntu` were all in a published exclusion
> list with lead references apiece and not a mirror among them. `certcc` is the
> feed where getting it wrong again would be hardest to see, because
> `corroborating` would look plausible on a card that genuinely adds no CNA, and it
> would drop the feed out of the numerator for a reason that is false of it. Its 13
> sole-source reserved rows are the proof. `tests/test_certcc.py` asserts the
> verdict and that a `redundant` feed is not in the exclusion set.
>
> **48 REQUESTS FOR THE IDS, AND 162 MORE KEPT ON PURPOSE FOR THE DATES.** This is
> the `jvn` question asked again and answered the other way, which is why it is
> written out rather than left to the diff.
>
> - **The id set does not need the per-note call.** Every note carries its own
>   `cveids` list, and over all 162 notes it agrees with the `/vuls/` uids **162
>   times out of 162**, with no id on either side the other lacks. `feed_jvn`
>   dropped 583 calls on exactly this finding.
> - **The dates do.** `date_added` is per VULNERABILITY and a note gains CVEs after
>   it is first published: of 307, **299 were added the day the note opened, 2
>   within a week and 6 up to 30 days later.**
> - **And the cost of the shortcut was measured, not argued**, because "6 rows, up
>   to 30 days" sounds ignorable. The same 299 rows through
>   `feedlab.disclosure_lead` both ways: **the note-date route reports 63 lead
>   references, the per-id route 56.** The shortcut over-claims this feed's
>   disclosure lead by 7 references, 2.47 points, in the direction that makes a
>   candidate look like a better detector than it is.
>
> That is the sharpest form of the rule this section keeps rediscovering: the
> cheaper route is not wrong about the thing you checked, it is wrong about the
> thing you did not. `date_added` is never null and never earlier than the note's
> own date, both checked over the same 307.
>
> **Two field traps, recorded because each cost time.**
>
> 1. **The API answers 200 with the failure inside the document.**
>    `/vuls/api/2026/` returns HTTP 200, `application/json`, and `{"error":
>    "Content requested either does not exist or you do not have permissions to
>    view it!"}`. Only `{year}/{month}/` answers. A caller checking the status code
>    reads a whole year as having no notes in it. This is the MyJVN trap in a
>    different costume, and this repository's own note is "read the log rather than
>    the exit status".
> 2. **`cve` is the BARE number and `uid` is the prefixed id.** `{"cve":
>    "2026-33197", "uid": "CVE-2026-33197"}`. Reading `cve` and matching the CVE
>    shape finds **zero** ids across 162 notes that all have some, and reports a
>    coordinator feed with nothing in it. That is exactly how this feed was first
>    scored at 0, in this session.
>
> An empty month is ordinary for a source publishing forty notes a year, and a
> month that did not answer is not, so the two are told apart by the TYPE of what
> came back rather than by its length: a list is an answer, empty or not.
>
> **`feedlab baseline --add`, because this merge would otherwise have cost a
> refetch of every other feed.** `build_baseline` replaces the recorded baseline,
> so learning about one new feed meant fetching all seventeen: the `zdi` merge an
> hour earlier spent 32 minutes and 6.8 GB doing it, and this one would have done
> it again. That is the trade this document refuses twice in its own words for
> re-scoring -- "must not put twelve more fetches on twelve third parties" -- and
> adding a feed is the same trade with no path. `--add` fetches only the named
> feeds and splices them into the stored rows, recomputing the derived half through
> the same function the offline rescore uses: **30 seconds instead of 32 minutes.**
>
> It also retired a compromise recorded above in this same file. The `zdi` block
> says its committed baseline row is 11 ids short of what its adapter returns,
> because the adapter was fixed after the rebuild and the alternative was a second
> full refetch. `--add zdi` closed that for nine seconds, so `zdi` now reads 4,299
> in both places and that paragraph documents a choice that no longer has to be
> made. `scored_at` is deliberately not advanced for feeds that were not re-read,
> on the same reasoning that stops `audit` recording a fetch it did not make.

> ### MERGED 2026-09-16. `acronis`, and the first feed here that a reader found before the harness did.
>
> `acronis` is in the profile. `feedlab/acronis.json` written by `feedlab score`
> against the seventeen-feed baseline, which is the set it has to be marginal to.
> The baseline then went to eighteen by `baseline --add acronis`, so the other
> seventeen keep their 2026-09-08 measurements and `scored_at` is not advanced for
> feeds that were not re-read; `extended: ["acronis"]` records exactly that.
> `feedlab.PENDING_FIRST_RUN` carries the name until the first live run puts it in
> the pin.
>
> A full rebuild was started first and abandoned, which is worth one line because
> the splice path exists for precisely this. `ubuntu.com` answered **HTTP 504** at
> offset 0 and the walk recorded **0 rows after 652s**, and `write_refusal` would
> have written that: it checks the feed SET against the profile and not whether a
> feed in it collapsed. A baseline carrying `ubuntu: 0` makes the next candidate
> look like it reaches CNAs nobody else reaches, which is the exact failure
> `test_the_recorded_baseline_describes_the_profile_that_actually_runs` was written
> about, arriving through the one door that test does not watch.
>
> **THE HARNESS DID NOT FIND THIS ONE.** Section 4's own residual-gap table has
> listed `Acronis` at 90 ids since 2026-09-06 and nothing was done about it, because
> the table is ordered by volume and 90 is tenth. On 2026-09-16 a reader at CCCS
> reported CVE-2026-87886 as an RBP the site could not see: reserved, no record,
> and carried by the vendor's own advisory since the day before, with broad press
> the same day. (It was NOT in CISA's KEV, catalogue 2026.09.16; the reader cited a
> commercial KEV whose feed is behind a signup, so that half is unverified here.)
> The ordering that put it tenth was not wrong about volume and was wrong about
> what to do next, and it is worth writing down that one message in a chat channel
> outperformed the scorecard queue.
>
> **WHY THERE WAS NO ROUTE, and the first answer was wrong.** The vendor serves no
> CSAF: `.well-known/csaf/` 404s on the advisory host and redirects on both apex
> and www, probed 2026-09-16. The only path from its advisories to this site was
> CERT-Bund republishing them into CSAF, and the obvious thing to suspect about a
> republisher is LAG.
>
> **It is not lag. It is coverage.** Measured rather than assumed: CERT-Bund
> carried the two reserved ids the site already listed **2 days and 0 days** after
> the vendor's own advisory (CVE-2023-48675, advisory 2023-11-17, sighted
> 2023-11-19; CVE-2026-33090, advisory and sighting both 2026-04-29). The
> republisher is prompt on what it carries. What it is not is complete: **88 of
> this feed's 147 in-window ids were in no merged feed at all**, so the route
> reached roughly 40% of the vendor, and nothing the site could see said which 40%.
> SEC-10986 was in the other 60%.
>
> **The general lesson, corrected.** A CNA reachable only through a third party
> that carries part of it is a coin flip per id, and it reads as COVERED today
> because `cnas_effective` asks whether we have sighted the CNA at all, not what
> share of its advisories we can see. A latency measurement would have found
> nothing wrong here. The metric that would have ranked this first is per-CNA
> sole-route coverage, and it does not exist.
>
> **The scorecard, and it is `REDUNDANT`:**
>
> | | |
> |---|---:|
> | ids, in window | 147 (88 not already seen) |
> | `cnas_reached` | 1 |
> | `cnas_new_effective` | **0**, local and live |
> | disclosure lead | **21 of 144 dated refs (14.6%)**, median 6d, max 261d |
> | unpublished now | 3 |
> | wall / bytes | 2.4s / 0.1 MB |
>
> Fails admissibility test 1 and clears test 2, which is `redundant` and not
> `corroborating`: it reaches no CNA the others do not, and it can surface an
> unpublished id, so it **stays in the coverage numerator**. This is the second feed
> merged on that verdict after `certcc`, and the distinction is the one that was
> once a single word and briefly excluded five feeds from the site's own numerator.
>
> **The cost line is the argument for the tail.** 2.4 seconds and 0.1 MB for 147 ids
> and 21 lead references, against `ubuntu` at 1,070s. Tier 3 assumes 2 to 3 CNAs per
> working day at a vendor page at a time; this one was a JSON API nobody had looked
> for, found by probing four guessed paths after the documented site turned out to be
> a JS app. The tier-3 rate may be pessimistic for any vendor whose advisory database
> has a front end, because a front end implies an API behind it.
>
> **The field trap, for the next adapter.** `description` is present and EMPTY on 231
> of the 248 advisories; the human-readable line is `summary`. An adapter reading the
> obvious field name returns 147 rows with nothing in them and reports `ok`. That is
> the `upstream` trap from the `ubuntu-osv` merge wearing a different field name, and
> it is now two for two: read the data before the field name.
>
> **NOT in `clock.OWNER_FEEDS`**, deliberately. The vendor publishing an advisory for
> an id it assigned would be an owner channel and would make these rows MUST rather
> than SHOULD. `owning_cna` is REDACTED for exactly the reserved population, so the
> assignment is an INFERENCE, and the site publishes zero MUST rows today. Acquiring
> the first one on an inference is the wrong way to acquire one. That is a separate
> change with its own measurement.

> ### MERGED 2026-10-06. `broadcom`, the second reader report, and four CNAs off one request.
>
> `broadcom` is in the profile. `feedlab/broadcom.json` written by `feedlab score`
> against the eighteen-feed baseline, which then went to nineteen by
> `baseline --add broadcom`. `feedlab.PENDING_FIRST_RUN` carries the name until the
> first live run puts it in the pin.
>
> **How it arrived.** A reader pointed at VMSA-2026-0007 (CVE-2026-59346 and
> CVE-2026-59347). Both ids were already on the site, through `csaf` only, which is
> CERT-Bund republishing the vendor. Broadcom serves no CSAF:
> `support.broadcom.com/.well-known/csaf/provider-metadata.json` is a 404 in
> `_candidates.json` and was again on 2026-10-06. That is the `acronis` shape, and
> the `acronis` lesson held: the republisher was prompt on what it carried and did
> not carry all of it.
>
> **The source.** The portal's advisory search is backed by an unauthenticated JSON
> endpoint (`POST .../securityadvisory/getSecurityAdvisoryList`) that answers the
> whole catalogue in one page: 4,907 advisories, 2.4 MB, about a second. It covers
> VMware, Brocade, Symantec and the mainframe line that was CA, so one request
> reaches four roster CNAs (`vmware`, `brocade`, `ca`, `symantec`).
>
> **The scorecard, and it is `DETECTING`:**
>
> | | |
> |---|---:|
> | ids, in window | 1,297 (162 not already seen) |
> | `cnas_reached` | 53 |
> | `cnas_new_effective` | **1** (`ca`), local and live, an upper bound |
> | disclosure lead | **152 of 1,256 dated refs (12.1%)**, median 2d, max 200d |
> | unpublished, per the card | 36, against the 2026-09-06 corpus |
> | wall / bytes | 1.0s / 2.4 MB |
>
> **The card's 36 is not the number of reserved ids.** `unpublished` is measured
> against the local corpus, which was a month old. Checked at CVE Services on
> 2026-10-06: 21 RESERVED, 12 published since the corpus, and 3
> (`CVE-2025-228869` to `228871`) unknown to CVE Services. Of the 21, **5 were
> already on the site** through `csaf` and **16 were in no feed**: twelve Brocade
> ASCG ids published 2026-10-02, SANnav CVE-2026-5769 (2026-07-28), CVE-2024-36297
> (2026-01-27) and CVE-2023-5648 and 5649 (2023-11-07). A first pass that checked
> only 2025 and 2026 ids found 13 and missed the three oldest.
>
> **The rolling-advisory trap.** `BSNSA24998`, "Brocade ASCG Vulnerability
> Disclosures", was first published 2025-01-08 and updated 2026-10-05. Its list row
> says only "Multiple". The twelve ASCG ids are on its page, and each also has an
> advisory of its own with the id inline and a 2026-10-02 date. Reading the rolling
> page would have dated all twelve twenty months before they were public. The
> adapter reads the per-id advisories, and an id listed by several advisories keeps
> its EARLIEST date, because the list is ordered by `updated` and first-seen would
> date a third-party id by the last product to ship it.
>
> **What it does not read, and it is a floor.** 2,833 of the 4,907 advisories list
> no id inline: 1,093 say "See CVE list in advisory" and 1,466 are null or empty.
> By prefix that is 1,353 VMware Tanzu, 801 mainframe, 460 Symantec and 41 Brocade.
> The ids are on each advisory's server-rendered page. Reading them is 2,833
> requests where this is one, and all 16 ids above were listed inline, so it is
> left for a separate change with its own scorecard. The count is in the health
> detail on every run so the gap stays visible.
>
> **NOT in `clock.OWNER_FEEDS`**, for the `acronis` reason and a stronger one: most
> ids this vendor lists are third-party ids its products ship (OpenSSL, curl, the
> kernel), so it is not the assigner for most rows.

**The Android bulletin parser was cancelled by measurement, and that is the whole argument
for the harness.** It was the top row of this table on the first draft, worth an estimated
4 to 6 CNAs, and it needed an HTML scraper walking a monthly index whose dated URL already
probed 404. Scoring OSV's `Android` ecosystem first showed it delivers **`google_android`,
`Google_Devices`, `qualcomm`, `MediaTek`, `Unisoc`, `imaginationtech` and `Arm`** for one
line of config. The entire claimed yield of a fragile scraper was already sitting behind an
adapter we have shipped for months. `Samsung_Mobile` is the only name the bulletin would
have added that OSV does not carry, and Samsung publishes its own feed, which probed 200.

Assume the same is true elsewhere in this table. **Nothing in Tier 2 gets written before
its scorecard is run against the already-merged set**, because the first estimate in this
document that got checked was wrong by its entire value.

The CSAF sweep is the highest-leverage item here and it is not one feed. It is a probe
that runs `.well-known/csaf/provider-metadata.json` against every roster CNA's known
domain, keeps what answers, and turns each hit into a config line rather than a parser.
The existing `feed_csaf` already handles ROLIE and directory distributions, so a
discovered provider costs one tuple entry. The 403 on Dell is the shape of the problem:
some vendors serve CSAF behind a WAF, and this plan does not authorise pretending to be a
browser to get past one.

> **CORRECTION 2026-08-26.** The sentence above used to read "a WAF that refuses a
> non-browser agent". That diagnosis was backwards, and it was never measured. Against
> `www.cisco.com`, five runs per string, the 403 cached at the edge:
>
> | User-Agent | |
> |---|---|
> | `rbp-cves/1.0 (CVE quality research)` | 403 |
> | `Mozilla/5.0 ... Chrome/128 Safari/537.36` | **403** |
> | `foobar/1.0`, `rbp`, `rbptracker/1.0` | 403 |
> | `rbp-cves/1.0 (see rbptracker.org)` | 403 |
> | `rbp-cves/1.0 (+https://rbptracker.org)` | **200** |
>
> A browser string is the one thing that does not work. What the edge wants is an
> ordinary crawler self-identification: a scheme-qualified URL, an email address, or a
> crawler keyword. So the fix was to say who we are and where to complain, which is more
> honest than the string it replaced, and no part of this plan had to be relaxed to do
> it. `test_the_user_agent_identifies_us_and_impersonates_nobody` holds the line for the
> next vendor 403.
>
> The same run found that `www.cisa.gov` 403s **the GitHub Actions runners only**,
> serving 200 to a desktop with the identical request, so it is cloud egress filtering
> and no header reaches it. Its advisories are read from the ROLIE feeds CISA's own
> metadata designates in CISA's own GitHub organisation, announced per run on the
> status page.

> ### RUN 2026-08-24 against the ten top-50 CNAs the gate cannot see. It buys nothing.
>
> `python -m rbp.feedlab probe-csaf --cnas WPScan,dell,TR-CERT,sap,huawei,twcert,HCL,qnap,juniper,hpe`,
> probing only hosts each CNA itself published to the Program (advisory pages, security
> contact, disclosure policy) rather than hosts guessed from an organisation name. Result
> in `feedlab/_csaf_probe.json`:
>
> | | |
> |---|---|
> | serve provider metadata at the well-known path | **1 of 10** (huawei) |
> | 404 at the well-known path | WPScan, sap, qnap, hpe, HCL, juniper |
> | 200 but not CSAF (an HTML error page) | dell, TR-CERT, HCL, juniper |
> | 403, a WAF refusing a non-browser agent | sap (`www.sap.com`) |
> | TLS certificate verification failure | twcert |
>
> **And the one hit is not usable.** `www.huawei.com` serves provider metadata publicly,
> listing 121 distributions, one directory per advisory. Every one of those directories
> returns **401 Unauthorized**: `changes.csv` and `index.txt` alike. The `/clear` root
> exists and is empty. So Huawei publishes a CSAF catalogue that no unauthenticated client
> can read, which is the cause of this document's own Tier 0 note that Huawei "returned
> zero advisories in scope", and the same run confirmed it live at `+0`.
>
> That also exposed the cap. `CSAF_MAX_DIRS = 12` against Huawei's 121 selects an arbitrary
> eleven advisories and reports a clean read, so even an authenticated Huawei would have
> arrived as a tenth of itself. The cap stays; it is now reported (see section 3).
>
> **The conclusion for the launch gate: the CSAF sweep does not buy margin.** Of the ten
> CNAs standing between the gate and headroom, nine publish no CSAF at the well-known path
> and the tenth publishes it behind authentication. Margin has to come from Tier 2's
> national CERT feeds or from Tier 3, both of which are parsers rather than config lines.

> ### PROBED AND REFUSED 2026-09-09. Patchstack and WPScan, the two largest missing
> ### CNAs on the roster, and the WordPress ecosystem has no reserved window to observe.
>
> Both rows in the table above are wrong about the route and right about the outcome for
> a reason neither row gives. **59 CVE IDs sampled across the two sources, 59 PUBLISHED at
> the oracle, 0 RESERVED.** Kept whole so neither host is probed again.
>
> **Patchstack has a machine-readable route, and it carries no CVE ids.** The row above
> says the HTML is all there is. It is not: `patchstack.com/database/` is a Nuxt shell that
> renders 20 rows server-side and pages through
> `https://vdp.patchstack.com/api/database/home?page=N`, JSON, 20 rows and ~15KB a page,
> allowed by that host's own robots (`patchstack.com/robots.txt` disallows `/api/`, but the
> API is not on that host). A `search=` parameter filters it. The record has a `cve` field.
>
> **The `cve` field is null on all 500 records the endpoint will serve, and on year-old
> records reached through `search=`.** CVE ids exist only on the server-rendered detail
> page, one request and ~84KB each, where exactly one appears under a `CVE ID` label linked
> to `cve.mitre.org`. So the cheap route is CVE-free and the CVE route is a page per
> vulnerability, against a host that **403s after about 36 detail fetches at 0.5s spacing**
> and clears within minutes, which is a throttle rather than a ban.
>
> Two caps to know before anyone re-reads it: `pagination.total` is **500** and
> `total_pages` **25** on every query including a filtered one, and page 26 is a clean 404
> rather than the soft 200 this document has been caught by four times. At the current rate
> of about 55 disclosures a day, 500 records is nine days.
>
> | measured 2026-09-09 | Patchstack | WPScan |
> |---|---|---|
> | sampled | 42 detail pages, 2026-08-31 to 2026-09-09 | 28 newest of a 650-row crawl |
> | carried a CVE id | 32 of 36 read (6 threw 403) | 27 of 28 |
> | RESERVED at the oracle | **0 of 32** | **0 of 27** |
> | leads record publication | 5, all by exactly 1 day | **0** |
> | same day | 14 | 0 |
> | trails | 13, max 140 days | **27, median 186 days, max 2,462** |
> | owners of the sampled ids | Wordfence 10, WPScan 9, Patchstack 6, GitHub_M 5, VulnCheck 1, openjs 1 | Patchstack 15, Wordfence 10, VulnCheck 1, mitre 1 |
>
> **A one-day lead at a UTC date boundary is not a lead.** Patchstack's maximum is +1 and
> its median is 0, against `zdi` at 55% and a 33-day median. It fails admissibility test 2.
> It would clear test 1, and comfortably: a single 500-record window crosses the 3-sighting
> floor for `Patchstack`, `Wordfence`, `WPScan` and `VulnCheck`, all unsighted. So the
> verdict is **`corroborating`**: mergeable, excluded from the coverage numerator, worth
> zero rows and zero effective CNAs. **That is section 2's opening paragraph arriving in
> the flesh** on the largest missing CNA on the roster. Merging it would move
> `cnas_sighted`, which looks like progress, and nothing a reader of this site can see.
>
> **WPScan's v3 API is not a 404, and there is a v4.** The row above was probing the wrong
> base. wpscan.com is now a WordPress.com site and the routes are under `/wp-json/`:
> `api/v3|v4/plugins/latest`, `themes/latest`, `plugins/<slug>`, `vulnerabilities/<uuid>`.
> Every one answers `403 {"status":"forbidden"}` unauthenticated, and the free researcher
> tier is **25 API calls a day**, which is not a feed. Same decision as Wordfence: an
> authenticated feed is a different decision from this one and is not taken here.
>
> Its public HTML is readable and does not need one. `/plugins?get=<letter>&page=N` serves
> 25 rows a page, each a `/vulnerability/<uuid>/` link with a published date, a title and
> no CVE id; the detail page is ~145KB and carries the id. The full A-Z crawl is 27
> requests and returned **650 vulnerabilities, 2014-08-01 to 2026-08-25**.
>
> **WPScan is a publication mirror, and by a wider margin than `euvd`.** Not one of the 27
> leads. The median trails record publication by half a year. And the owner column is the
> finding that closes the row: **not one WPScan-assigned id in the newest 28**, so the feed
> would not credit the CNA it was on this table to buy. `euvd` at least had zero lead;
> this has negative lead.
>
> **The general result, which is why this block is longer than a rejection needs to be.**
> Apply this document's own rule, *ask what makes the source publish*. Wordfence, Patchstack
> and WPScan are all CNAs, they compete on how fast they publish, and they publish the CVE
> Record at or before the moment the advisory goes public: Patchstack's detail page carries
> the id on the day of disclosure (5 of 5 sampled same-day entries) and that id is already
> PUBLISHED. **There is no reserved window in the WordPress plugin ecosystem to observe.**
> The largest missing CNA on the roster is missing for coverage and is structurally
> incapable of producing a row, and section 5's rule to sequence the tail by volume
> descending puts it first. Volume is not yield, which section 2 says of `msrc` and now
> says of the top of Tier 3.

> ### PROBED 2026-09-09. `oss-security`, and the cheapest detector this document has found.
> ### Six requests bought seven reserved ids no merged feed sees.
>
> A new class, and it is not in the table above because the table is aggregators and vendor
> pages. A disclosure MAILING LIST is neither. It publishes because a poster decided to
> post, which by section 2's rule ("ask what makes the source publish") is the `zdi` shape
> rather than the `euvd` one: nothing about it waits for a CVE Record.
>
> **The route is a month index and nothing else.**
> `https://www.openwall.com/lists/oss-security/YYYY/MM/` lists every message for the month
> with its subject, 15 to 75KB, **one request a month**, archived unbroken back to 2008/02.
> `www.openwall.com/robots.txt` blocks named crawlers and not `*`. A four-year window is
> **48 requests and about 2.5MB**, incremental at one request a month afterwards. For scale:
> `zdi` is 4 requests and 17MB, `certcc` is 210 requests, `csaf:ncsc-nl` is 1,031 and 111MB.
>
> **Measured over 2026-04-01 to 2026-09-09, from subject lines only:**
>
> | | |
> |---|---:|
> | requests | **6** |
> | messages indexed | 1,838 |
> | distinct CVE ids in SUBJECTS | 1,105 |
> | PUBLISHED at the oracle | 1,087 |
> | REJECTED | 2 |
> | **RESERVED** | **16** |
> | of those, absent from all 2,359 rows the live run publishes | **7** |
> | dated references leading record publication | **293 of 1,087 (27.0%)**, median 1d, max 127d |
> | same day | 646 |
> | trailing | 148 |
>
> The lead figure against the committed cards: `zdi` 55.31% at a 33-day median, `jvn` 33.6%
> at 6 days, **`oss-security` 27.0% at 1 day**, `certcc` 22.26% at 8 days, `csaf:ncsc-nl`
> 4.07% at 8 days. The median is short because most of the traffic is distro advisories
> posting at the same moment the record publishes, and the median is not what this feed is
> for. The tail is: 127 days at the far end, and sixteen ids that have not published at all.
>
> **The seven, named, because a sole-source claim should be checkable.** Every one is a
> numbered vendor advisory posted to the list, not chatter:
>
> | id | posted | the advisory |
> |---|---|---|
> | CVE-2026-71196 | 2026-09-03 | OpenStack Glance, OSSA-2026-038 |
> | CVE-2026-78331, CVE-2026-78332 | 2026-08-24 | NethServer, multiple vulnerabilities |
> | CVE-2026-79604 | 2026-09-08 | Xen, XSA-512 v3, oxenstored |
> | CVE-2026-79605, CVE-2026-79606 | 2026-09-08 | Xen, XSA-513 v3, Tapdisk |
> | CVE-2026-84939 | 2026-09-08 | Apache FreeMarker |
>
> Two of the seven are already past `min_age_days = 7` and the other five mature into it,
> so this is a snapshot of a rate rather than a stock. Against the per-feed sole-source
> counts this document records elsewhere (`zdi` 24, `debian` 36, `alpine` 23, `certcc` 13,
> `redhat` 10, `ghsa` 5), **seven in six months of subject lines, before a single message
> body has been read, is in the range that got `zdi` and `certcc` merged.**
>
> **And it is a floor twice over.** Only subjects were read; a CVE id that appears only in
> a body was not counted, and reading bodies is one request a message, about 300 a month.
> The adapter this suggests reads month indexes for the window and stops there.
>
> **Full Disclosure is the same idea and does not survive the comparison.**
> `https://seclists.org/fulldisclosure/YYYY/Mon/` indexes the month, but its subjects name
> the product rather than the id: 12 ids in the August index against `oss-security`'s 212.
> So it is a body crawl by construction. 45 of the 161 non-reply messages in August and
> September were read: **255 distinct ids, 251 PUBLISHED, 4 RESERVED, and 2 of the 4 absent
> from the site, both of them the same NethServer pair `oss-security` already carries.**
> Marginal contribution over `oss-security` in this sample: **zero**, for 45 body fetches
> against six index fetches. `seclists.org/robots.txt` blocks no general crawler and states
> that IPs "which make hundreds of requests in a short period of time will be banned",
> which is the exact shape of the only crawl that would make this feed work.
>
> **What this probe does not establish is admissibility test 1, and the block below scores
> it.** Marginal CNA yield needs the roster and the baseline, which is `python -m rbp.feedlab
> score`. That read was the open defect this probe ran into, a working baseline shared across
> every branch on the machine, and it is now guarded: `score`, `audit` and a rescore refuse a
> baseline whose feed set is not the running profile. Seven sole-source ids in six months of
> subjects say nothing about marginal CNA yield on their own, and a candidate clearing test 2
> while failing test 1 is `redundant`, which is mergeable and stays in the numerator. Scored
> the same day, and that is what it turned out to be.
>
> One design note the probe already settles. An `oss-security` post is a publication event
> with a date, but the poster is not reliably the owning CNA, and a forwarded advisory reads
> identically to a first-party one. So the slug stays OUT of `clock._ORIGIN_KIND`, where the
> map's documented fail-safe reads it as a tracker and it can never start a 72-hour MUST
> clock. That is the same treatment `debian` and `alpine` get, and for a better reason than
> theirs.

> ### SCORED 2026-09-09, on the four-year window. `redundant`, which is `certcc`'s verdict,
> ### and 9 sole-source rows against `certcc`'s 13.
>
> The probe above read six months of subject lines by hand. This is the harness, over the
> window the pipeline gathers, against the recorded baseline and the pinned live run.
> Card in `feedlab/oss-security.json`.
>
> | | |
> |---|---:|
> | in-window ids | 2,471 |
> | not already in the baseline | 363 |
> | roster CNAs reached | 61 |
> | **marginal CNAs (test 1)** | **0** |
> | dated references leading publication | **807 of 2,430 (33.21%)**, median 1d, max 408d |
> | unpublished at the corpus (test 2) | 40 |
> | **RESERVED at the live oracle** | **19** |
> | **reserved and in no merged feed** | **9** |
> | cost | 45 requests, 1.2 MB, 46.1s |
> | verdict | **`redundant`** |
>
> **`redundant` is mergeable and stays in the numerator.** It is the verdict that fails
> test 1 and clears test 2, which is the opposite shape from `corroborating` and the one
> `certcc` was merged on eight days ago. So the question this card asks is not whether the
> feed is admissible. It is whether nine rows are worth 45 requests.
>
> **The zero is firm rather than provisional, and that is worth one line because the card
> hedges it.** Every marginal figure here is printed as an upper bound, because this machine's
> baseline is 11,613 rows colder than the live run at `alas`, `csaf`, `debian`, `ghsa`,
> `ghsa-repos` and `osv`, and a colder baseline flatters a candidate. An upper bound of 0 is
> 0. There is no reading of the depth shortfall that gives this feed a marginal CNA.
>
> **The lead figure went UP against the hand probe, and the reason is the window.** The probe
> measured 27.0% over six months at a 1-day median and a 127-day maximum; the full window is
> 33.21% at the same median and a 408-day maximum. Six months of a mailing list is mostly
> distro traffic posting the day the record publishes, and the long leads are rare events that
> a wider window catches more of. Against the committed cards: `zdi` 55.31% at 33 days,
> **`oss-security` 33.21% at 1 day**, `jvn` 33.6% at 6 days, `certcc` 22.26% at 8 days.
>
> **Two numbers on this card mean different things and one of them is the stale index.**
> `unpublished_n` is 40 and the live oracle says 19. `disclosure_lead` counts an id as
> unpublished when it is RESERVED in the corpus **or absent from it**, and the local index
> predates the run, so the 21 difference is mostly ids published since the index was built.
> The docstring already says an absent id "can also mean a stale index"; this is that,
> measured. **The number to quote is 19**, and the number that decides anything is 9.
>
> **The nine, over four years.** Seven are the probe's, unchanged. Two are older than the
> probe's window and are the same shape: `CVE-2024-35347`, Xen Security Notice 2, posted
> 2025-03-05, and `CVE-2025-14269`, a Kubernetes Headlamp advisory posted 2025-12-17. Both
> have been publicly referenced and unpublished for months, which is the row this site exists
> to publish, and neither appears in any of the seventeen merged feeds.
>
> **NOT MERGED IN THIS COMMIT, and the adapter is deliberately in `feeds.ADAPTERS` and not in
> `cli.PROFILES["weekly"]`.** `feedlab.fetch` refuses to score a feed that is not an adapter,
> on the rule that being scoreable and being runnable must be the same condition, so a
> candidate has to be wired in before it can have a card. The profile is what the cron runs
> and what reaches the site. Merging is one line in `_WEEKLY`, and
> `test_it_is_an_adapter_and_deliberately_not_in_the_profile` fails the moment it is added,
> which is the intended cost: the diff that merges this feed is the diff that inverts that
> test.
>
> ### MERGED 2026-12-19. `oss-security`, on rows per request.
>
> `oss-security` is in the profile, and the test above is inverted in the same diff
> (`test_it_is_in_the_profile_the_cron_runs`). The baseline went to twenty by
> `baseline --add oss-security`, and `feedlab audit` re-scored the card against the
> 2026-12-19 pin. `feedlab.PENDING_FIRST_RUN` carries the name until the first live run
> puts it in the pin.
>
> | | 2026-09-09 | 2026-12-19 |
> |---|---:|---:|
> | in-window ids | 2,471 | 3,493 |
> | **marginal CNAs (test 1)** | **0** | **0** |
> | dated references leading publication | 807 of 2,430 (33.21%) | 1,106 of 3,454 (32.02%) |
> | unpublished at the corpus (test 2) | 40 | 38 |
> | wall | 46.1s | 51.1s |
> | verdict | `redundant` | `redundant` |
>
> **The decision was the one the card left open:** nine reserved rows in no merged feed, for
> 45 requests a run. Against the other two detection feeds that is the fewest rows and the
> most rows per request (`certcc` 13 for 210, `zdi` 24 for four), and the rows are the kind
> this site exists for, publicly referenced and unpublished for months. The reserved count
> was not re-measured at the live oracle on the merge day; the first live run's `/status`
> line is where it shows next.
>
> **The zero is still firm.** The 12-19 baseline is 42,661 rows colder than the live run,
> almost all of it `csaf`, and an upper bound of 0 is 0.

Tier 2 lands somewhere around **35 to 42% of roster, 51 to 61% of reachable**, and the
range is that wide because six of eight rows are estimates.

### Tier 3: the long tail, which is 186 CNAs at one CNA per parser

This is where 50% of roster is either reached or abandoned. Nothing about it is clever:
it is a vendor advisory page at a time, RSS where it exists, HTML where it does not, each
one a separately breaking dependency on someone else's CMS.

**Rate: assume 2 to 3 CNAs per working day**, including the scorecard and the test. To go
from Tier 2's ~200 effective CNAs to 270 (50% of roster) is roughly **25 to 35 working
days**. To go from there to the 371 ceiling is roughly **another 40 to 50**, because the
remaining CNAs are the smallest and the least likely to publish a machine-readable feed.

Sequence the tail by **volume descending**, so the highest-volume unsighted CNA is always
next. That ordering is also the ordering that maximises the chance of finding real RBPs,
which is the point of the exercise rather than the number.

---

## 5. What this costs, honestly

| stage | new feeds | cumulative roster % | cumulative reachable % | effort |
|---|---:|---:|---:|---|
| now | 9 | 21.7% **measured** | 31.5% **measured** | |
| after the admissibility split | 9 | 21.5 to 21.7% **measured** | 31.3 to 31.5% **measured** | 1 to 2 days |
| Tier 0 | 11 | 24.1% **measured** | 35.0% **measured** | 1 day + 3 prerequisites |
| Tier 1 | 11 | ~25.4% **measured** | ~37% **measured** | 2 days |
| Tier 2 | ~25 | ~35 to 42% *estimate* | ~51 to 61% *estimate* | 2 to 3 weeks |
| Tier 3 to gate | ~90 | **50%** *estimate* | 73% *estimate* | 5 to 7 weeks |
| Tier 3 to ceiling | ~250 | **68.8%** | 100% | 4 to 6 months |

The first four rows are measured against the live corpus and the pinned roster. Everything
from Tier 2 down is an estimate, and the gap between the two halves of this table is the
honest statement of what is known.

Three things this table is saying that are worth saying in words.

**THE GATE CLEARS.** Samsung Mobile shipped 2026-08-23 and took top-50-by-volume
effective coverage from 39 to **40 of 50, exactly 80%**. One page, one fetch, 420 rows,
72 SamsungMobile sightings against a floor of 3.

Measured before a line of the adapter was written, which is now the rule: the OSV `GIT`
probe predicted +18 CNAs and the adapter delivered +0 because the two were reading
different fields. This one was checked the same way first and delivered what it promised.

The margin is **zero**, which is the cost of the gate having no second condition. Ten
top-50 CNAs remain under the floor (WPScan, dell, TR-CERT, sap, huawei, twcert, HCL,
qnap, juniper, hpe) and any one of them would give headroom.

**The cheap work did not reach the gate on its own, and this was the last step.** Tier 0 and Tier 1 take top-50-by-volume effective coverage from **31/50 to
39/50, 62% to 78%**, against an 80% gate that needs 40. The roster share reaches about
25.4%. One more top-50 CNA clears it; the nearest are Samsung Mobile, which publishes its
own feed and probed 200, then dell, sap, huawei, twcert, juniper, hpe, qnap, HCL, TR-CERT
and WPScan.

**The last 30 points cost more than the first 30.** Going from 50% to the 68.8% ceiling is
roughly 160 more CNAs averaging fewer than 20 published CVEs each. Each is a parser with
the same maintenance cost as `dell` and a hundredth of the yield.

**Maintenance is the real bill.** 250 adapters against 250 third-party pages will break
continuously. At a very optimistic 1% breakage per feed per month, 250 feeds means 2 to 3
broken feeds at any given time, permanently. That is why sections 2 and 3 come first: at
that scale, the guards are the product and the adapters are the easy part.

---

## 6. Stopping rule

The plan needs a defined end, or it becomes a permanent reason not to launch.

**First, a fact about the 50% that changes what the stopping rule can honestly be.**

`GATE_PCT = 50.0` was set when the gate figure was `cnas_sighted` over a corpus-derived
denominator. The numerator later moved to `cnas_effective` and the denominator to the
pinned 539-CNA roster, and **the threshold was never re-derived.** 50% is not a considered
judgement about the current metric. It is a number left behind by two metric changes that
each made it harder to clear, and it now sits 21.8 points above what the current feed set
can reach at all.

That is a real problem and it has an obvious wrong answer. Lowering the threshold to meet
the measurement is exactly what this site exists to criticise:

> A project whose thesis is that the CVE Program removed its numeric thresholds and
> replaced them with private discretion cannot launch by quietly moving its own threshold.

So the threshold gets re-derived **in `PLAN.md`, in public, with the date, the old metric,
the new metric and the reasoning**, or it does not move. There is no third option, and
"leave 50% in place and never launch" is not the safe choice it looks like: an unreachable
gate is a private decision not to launch, wearing a number.

**The panel's proposed replacement, which is a conjunction rather than a single number:**

- a volume-weighted condition, achievable and already close: **top-50-by-volume at 80%**,
  currently **37 of 50**, with `pct_volume_attributable` at 90.1%
- **plus** a roster-share floor set from the reachable ceiling rather than from a round
  number, so the two ceilings in section 0 are what the gate is derived from

A conjunction is harder to game than a percentage, and the volume-weighted half is the one
that actually tracks whether the site can see the CNAs that matter. This is **your call,
not the plan's**, and it is the single decision blocking everything downstream of Tier 1.

If the threshold stays at 50% of roster, that is 73% of reachable, and section 5 says it
costs roughly 5 to 7 weeks of Tier 3 after Tier 2. The remaining 100 CNAs then become the
post-launch beat that PLAN.md section 9 already argues for.

**Stop adding tail feeds when three consecutive scorecards show `rbp_rows == 0` over a
90-day backtest.** At that point new feeds are buying coverage and not detection, the two
have come apart, and continuing is optimising the gauge instead of the engine.

**Reassess the ceiling if the roster changes shape.** 68.8% is a fact about today's
roster and today's window. `tests/test_roster.py` already fails on drift; the ceiling
should be recomputed and republished on every roster refresh, because a number this
load-bearing must not be a comment in a markdown file.

---

## 7. What has to change in the code

Ordered by dependency, not by size.

0. **Prerequisites to Tier 0, which are not feed work and come first:** a `csaf` branch in
   `report._u` keyed on the captured publisher and tracking id; a `csaf` entry in
   `_ORIGIN` keyed on **provider** so two vendors corroborating a row count as two;
   plus panel items 7 and 14 (bulk-reporter matcher, per-adapter instrumentation).
1. `rbp/coverage.py`: split feeds into detecting and corroborating; compute
   `cnas_effective` over detecting only; return `reachable_total`, `pct_reachable`, and
   `ceiling_pct` so the site can publish the ceiling beside the count.
2. `rbp/feedlab.py`: new. The scorecard harness in section 3.
3. `rbp/feeds.py`: parallelise `gather` without disturbing per-feed health recording;
   seed shrink baselines for new feeds; expand `feed_osv` ecosystems; add the CSAF
   `.well-known` discovery probe.
4. `rbp/cli.py`: profile change once Tier 0's runtime is measured.
5. `rbp/launch.py`: condition 1 reads the new fields; the gate fails when a detecting feed
   that contributed to the published figure is FAILED.
6. `rbp/site.py` and `/method`: publish reachable, ceiling, per-feed detecting or
   corroborating status, and per-feed RBP yield. The feed inventory stops being a list of
   names and becomes a table with a yield column.
7. `tests/`: a scorecard fixture per merged feed; a test that fails if a feed is counted in
   `cnas_effective` without a passing disclosure-lead backtest on file.

Item 1 lowers the published number. It ships first anyway.
