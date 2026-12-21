# Spec: structural-failure escalation for the daily refresh

## The property to deliver

Today, `run_refresh` isolates failures from the feed correctly (a resolver returning `None`
leaves the entry stale, never empty) and produces an excellent per-failure diagnosis via
`diagnose()`. What's missing is **escalation**: the job only exits non-zero when *every* source
fails (`if failures and len(failures) == len(variants)`), so a single `page_index` source breaking
is recorded in the step summary but the run passes and nobody is notified.

Deliver: when a source that **was** resolving **stops** resolving for a **structural** reason,
(a) the nightly job fails, and (b) a deduplicated GitHub issue is opened with the diagnosis —
and is auto-closed when the source recovers. Transient (network) failures and mass outages must
**not** trigger this, or the signal drowns in false alarms.

Keep the two existing invariants intact: the feed never breaks (isolation stays), and the repo
stays deterministic (no clock/committed operational state — see `docs/architecture.md`).

---

## 1. The core distinction: structural vs transient

This classification is the whole false-alarm gate. Sharpen the boundary so it's **"did the request
succeed?"**, not "was there an error":

- **STRUCTURAL** — the request *succeeded* but the content was wrong or absent. These essentially
  never self-heal; escalate. Maps from the current `diagnose()` outcomes:
  - `lister raised <ParseError>` — a parse/attribute/key error (not a network error)
  - `listing empty` **when the endpoint was reachable** (HTTP 200 / a real directory that came back
    with zero candidates) — the page changed shape
  - `listed N candidates, none matched \`match\`` — regex/layout regression
  - `matched \`X\` but version_pattern extracted no token`
  - `resolver returned None; N candidates at <endpoint>` — **only when the resolve's own fetches
    succeeded.** This branch is reached precisely when the re-listing found the artifact and
    extracted its token, so it has no structural evidence of its own; if the trace of the resolve
    attempt (marked before `strategy.resolve`, distinct from `diagnose`'s re-listing) classifies
    TRANSIENT, the failure is transient. See §1d.
- **TRANSIENT** — the request itself *failed*. Usually self-heals by tomorrow; do **not**
  escalate per-source.
  - connect/read timeout, DNS failure, connection refused, TLS error, 5xx, 429
  - i.e. the network-exception class, and `listing … unreachable`

**Key refinement to `diagnose()`:** it currently lumps "empty **or** unreachable" into one string.
Split them — *reachable-but-empty* is STRUCTURAL (the thing moved / the page was redesigned),
*unreachable* is TRANSIENT. This split is what lets most real breaks (moved page, changed layout)
escalate immediately while genuine network flakiness stays quiet, **without needing an N-day
threshold or any persisted failure counter.** The classification is the gate.

Similarly split the top-level `except` in `main()`: a resolver raising a **client/network**
exception is TRANSIENT; raising anything else (parse, key, type) is STRUCTURAL. Classify by
exception type, not by the fact that it raised.

Implementation: have `diagnose()` (and the top-level except path) return a structured result
`(reason: str, failure_class: Literal["structural","transient"])` rather than a bare string. The
existing human-readable `reason` is preserved verbatim for the issue body and summary.

### 1z. Never-resolved keys belong to the audit — and now it has the check

Escalation requires structural **AND** regression, so a key that never resolved is filtered out by
design and handed to `distro-iso-feed-audit`. For a long time that handoff had no receiving end: the
audit only asked which keys *upstream* yields that the config lacks, never whether a configured key
names anything real. `ubuntu-unity:desktop-interim` lived in that gap from the day it was added.

`audit.resolve_findings` closes it, and three properties are load-bearing:

- It runs **before** the `enumerable: false` short-circuit, beside `pins()`. That exemption is
  precisely where the dead variant hid, and its declared reason was the channel mechanic that broke
  it.
- It reports **STRUCTURAL only** (mark/slice `client.trace`, then `classify_outcomes`). A dead
  mirror must never turn into a wall of "unresolvable" findings; `SumsUnavailable` and a
  budget-exhausted host both read as TRANSIENT and are skipped.
- It is `--strict` in `config-audit` (on push, when `config/sources.yaml` changes) and non-strict in
  the weekly `discover` run. There are no PRs in this repo, so the config commit is the only moment
  a gate can exist.

Discovery already had this proof — `propose_variants` resolves a synthesized variant and drops it if
it "resolved to nothing". The asymmetry was that automation verified itself and hand-written config
was verified by nothing.

### 1a. Signing failures classify themselves

This spec's two axes govern **resolve** failures. Signing has its own classifier and deliberately
does not carry a `failure_class`: `verify_signing_key` returns REJECTED **only** on evidence. The
evidence is one of:
- the key URL serves a key other than the pin;
- gpg read the fetched bytes and found a signature that is not the pin's, a pin signature that no
  longer checks out, no signature at all, or a valid pin signature over a file that doesn't list
  this artifact;
- a required fetch (key, signature, and for `covers: checksums` the signed body) was *answered*
  structurally: a 4xx other than 429, or an empty 200.
Couldn't-check — gpg absent or unable to read the signature, a network failure on one of those
fetches, or no checksum to check against — is DEFERRED and never reaches the report as a signing
failure. **The verdict IS the classification: DEFERRED is transient, REJECTED is structural.** The
one exception is no checksum to check against: a timeout raises before signing runs, so a release
with no checksum means the file is missing or omits it, which `sidecar-missing` reports. `cause` says *which*
evidence, and only `foreign-signer` can be a key rotation. Reading every REJECTED as a rotation is
how #17 sent the reader after a Parrot key that did not exist: the 7.4 file was simply unsigned.

A `failure_class` field on `SigningFailure` would therefore be the constant `"structural"`
forever, and a filter on it could only ever be a no-op whose one failure mode is silently
swallowing a real key rotation. Do not add one. Never classify a *verdict* from the `Client` trace
either. The trace is global to the run, and even a correctly-scoped slice would flip a genuine
rotation to TRANSIENT the moment one retried-then-succeeded timeout landed in it, suppressing
exactly the tamper case that must never be suppressed. The one read of the trace is narrower:
when a required fetch returned **no body at all**, its own outcomes for that one URL say whether
the host answered (4xx → evidence) or the network failed (→ DEFERRED). That is the same split
`diagnose` makes for a resolve. Bytes that did arrive are judged by gpg alone.

The invariant that keeps this honest: **an environmental hiccup must never strip a valid pin or
flap an entry's `verify` level.** A `checksum=None` (the sums fetch did not land) is the case that
once broke it — it fell into "the checksum is absent from the signed file" and was reported as a
key rotation, on a key that had not rotated. `enrich` broke it again on 2026-09-21: a keyserver
blip deferred 118 variants, and each same-release record was rewritten without its pin (142
pinned → 24, back the next day). The runner now enforces it (`run_refresh._verified_to_keep`).
A gpg-verified record is kept against the same release short of VERIFIED, against a new release
REJECTED, and against a new release DEFERRED at a new URL. The one exception is a new release
DEFERRED at an *unchanged* URL (a stable symlink, a respin): it is published unpinned, because the
kept checksum would no longer match the bytes behind that URL.

A REJECTED against the release the record carries is reported, with one narrow exception
(`run_refresh._refused_recheck`): the only evidence is a **403** on a fetch the gate needed, and
the release is the carried one — same version, same URL, checksum unchanged or not fetched. The
403 comes from `SigningOutcome.status`, the per-URL answer of the narrow read above, never from
the run trace. That is a host refusing this client. clonezilla.org's CDN refused GitHub runners in
the runs that opened #38 (2026-11-16), #39 (11-18) and #64 (12-08), each time over a release the
feed already carried, verified. The record stays, a warning is logged, and nothing opens. A 404 still escalates, since
deleting a signature is the cheapest way to strip one. So does a refused *new* release (#42),
because then a release is being held.

### 1b. A configured sidecar that timed out is TRANSIENT, not a checksum-less entry

Resolving one variant is a multi-fetch operation (index, sums, torrent, torrent-sums, key, sig).
Against a flaky host each fetch independently succeeds or fails, and without care the published
`Release` is an arbitrary combination of survivors. A *configured* sidecar that failed
transiently raises `SumsUnavailable`, which routes through the existing resolver `except` as
TRANSIENT: entry untouched, retried next run, no issue.

A **404** sidecar still resolves with `checksum=None`, so a new release publishes, but the run fails
with a `sidecar-missing` regression: a file the config names must arrive. Nothing configured is
optional. A variant with no sidecar says so by leaving the param out, as Tails does. This used to pass
silently, on the claim that sources carry optional sidecars; a census found none, and EndeavourOS had
shipped without a checksum for 69 days behind it. A release that already has its checksum keeps it, so
a bad day never strips proof or re-notifies subscribers. Torrents follow the same rule, and the ISO
always publishes. The exception is a torrent that lags and names an older release, which is quiet.

### 1c. Per-host failure budget

A host that fails `client.DEFAULT_HOST_BUDGET` fetches *transiently* in one run has the rest of
its URLs skipped, recording a `BUDGET_EXHAUSTED` trace entry (a `str`, so it classifies TRANSIENT
— skipping must never read as a content regression). Counting rules that matter:

- **Only transient failures count.** A 4xx means the host answered and one file is gone; charging
  those would skip a healthy mirror.
- **Cumulative, never consecutive.** In the incident that motivated this, successes were
  interleaved among the failures, so a consecutive counter — what every off-the-shelf circuit
  breaker implements — would have reset constantly and never tripped.
- **No half-open recovery.** For a nightly batch, "this host is having a bad night; leave its
  entries alone and retry tomorrow" is the correct semantics.

### 1d. `diagnose` re-fetches, so it must be told what the failing fetch did

`diagnose` deliberately hits the wire again — that is how it reports the candidates upstream lists
*now*. The cost is that its own trace slice describes a **different fetch** from the one that failed,
and on 2026-08-28 that inverted the verdict: `debian:netinst` lost three tries to a handshake timeout
and `Network is unreachable`, `autoindex` collapsed them to `[]`, the resolver returned None — and the
re-listing 3s later served all 8 files. Textbook TRANSIENT, filed as a structural regression, on the
strength of the retry that worked.

So the resolve loop marks `client.trace` **before** `strategy.resolve` and passes that slice's
classification to `diagnose` as `attempt_class`. It is applied in exactly one place — the terminal
`resolver-none` branch — and nowhere else:

- `none-matched` / `no-token` carry **positive evidence** that holds whatever the network did. A blip
  landing in the same run must not swallow a real break, so they stay STRUCTURAL.
- `reachable-empty` already reads `diagnose`'s own trace, which is the right one there: an empty
  listing is only structural if that listing actually arrived.
- The terminal branch is the one with **no evidence of its own**. Either the config still selects an
  artifact and extracts its token, or the variant configures no `match` at all (61 of 248 today --
  every `json_api` and `stable_symlink` one), so there was never a selection to check. Neither
  contradicts the attempt's failed fetch, which is why it is the only branch the attempt decides.

Same shape as `SumsUnavailable` (§1b) — a transient sub-fetch must not reach `diagnose` as a bare
`None` — and the same discipline `audit.resolve_findings` already used, which is why the audit never had
this bug.

---

## 2. The escalation trigger

A failure escalates (red job + issue) iff **both**:

1. **`failure_class == "structural"`**, and
2. **the variant has a record in `state.json`** at load time — i.e. it *was* resolving. A variant
   that never resolved is a config/PR-time problem already covered by `distro-iso-feed-audit` and
   `--dry-run` at add time; don't double-handle it here. This is the "was resolving, now isn't"
   semantics.

Call a failure meeting both a **structural regression**.

**Mass-outage guard.** If the structural-regression *count* exceeds a threshold (e.g. `> 5`
sources, or `> 25%` of selected), treat it as an infrastructure event, **not** N separate source
breaks: still fail the job, but open **one** "refresh: multiple sources regressed" issue rather
than flooding the tracker. (A true mirror-network outage mostly lands in TRANSIENT and won't reach
here anyway, but this guards the case where a shared dependency breaks many parsers at once.)

---

## 3. Changes to `run_refresh.py`

- **Classify** every failure into `(reason, failure_class)` per §1 (both the `resolve()` except and
  the `diagnose()` path).
- **Record regression flag**: for each failure, compute `regression = key in state` (state is
  already loaded as `State.load(STATE)` before the loop).
- **Emit a machine-readable report** via a new `--report <path>` flag: write JSON to the given path
  (a temp path — see §5 determinism). Schema:
  ```json
  {
    "generated_run": "<opaque run id or ISO timestamp — NOT committed>",
    "total": 55,
    "resolved": 53,
    "failures": [
      {
        "key": "nobara:kde",
        "reason": "listed 12 candidates, none matched `Nobara-…` (e.g. …)",
        "failure_class": "structural",
        "regression": true,
        "endpoint": "https://…",
        "last_good_version": "41-1.3",          // from state, or null
        "repro": "uv run distro-iso-feed-refresh --dry-run --only nobara:kde -v"
      }
    ]
  }
  ```
- **Keep the existing exit behaviour for the catastrophic case** (`all failed → return 1`, which
  aborts before commit — correct, there's nothing to publish). Write the report **before**
  returning in that path too.
- **Do NOT move the per-source gate into `run_refresh`'s exit code.** The render must succeed and
  the feed must commit even when a source regressed (the feed is valid — one entry is just stale).
  So `run_refresh` returns `0` for a structural regression, having written the report; the
  **workflow** turns that report into the failing exit and the issues (§4). This keeps rendering and
  health-gating as separate concerns, and keeps all GitHub-specific logic out of the Python, exactly
  as the `discover` PR flow already does.

The existing `write_summary()` (step-summary markdown) stays — it's the human view; add the
`failure_class`/regression columns so the summary distinguishes "stale (transient, will retry)"
from "regressed (structural, issue opened)".

---

## 4. Workflow changes (`.github/workflows/refresh.yml`)

Add `issues: write` to the job `permissions` (currently only `contents: write`).

- **Resolve and render step:** add `--report "$RUNNER_TEMP/report.json"` to the
  `distro-iso-feed-refresh` invocation.
- **Commit step:** change its condition to `if: ${{ always() && !inputs.dry_run }}` so the (valid)
  feed still commits even though a later gate step will fail the job. Its own `git diff --cached
  --quiet` empty-commit guard is unchanged, so the determinism invariant holds.
- **New "Health gate & issues" step** (`if: ${{ always() && !inputs.dry_run }}`, needs
  `issues: write`, reads `$RUNNER_TEMP/report.json`), using `gh` / `actions/github-script`:
  1. **Open/dedupe** an issue for each structural regression (§4 rules).
  2. **Auto-close** issues for sources that recovered.
  3. **Exit non-zero** iff there is ≥1 structural regression this run — *this* is what turns the
     nightly job red. The gate exit is authoritative and independent of the Issues-API calls
     succeeding (issue filing is best-effort; a GitHub API hiccup must not turn a real regression
     pass, nor a clean run fail).

Because the gate lives in its own `always()` step *after* commit, you get all three outcomes at
once: **feed committed, job red, issue opened.**

---

## 5. Issue automation rules

- **Unit = one issue per `distro:variant` key.** Per-source is more actionable and closes cleanly;
  the mass-outage guard (§2) prevents flooding.
- **Dedupe on identity, not occurrence.** Label every issue `refresh-failure` and use a
  deterministic title `refresh failure: <key>`. Before opening, search open issues by that
  label+title; if one exists, **do not open a second**, and **do not comment every night** (that
  rebuilds the noise). Update quietly at most — e.g. edit a "last seen failing: <run>" line in the
  body, or comment only on a *transition*, never on every recurrence.
- **Body = the diagnosis, verbatim.** Title `refresh failure: nobara:kde`; body carries the
  report's `reason`, `endpoint`, `repro` command, `last_good_version` (so the reader sees how stale
  the served entry now is), and the run link. It's a work ticket, not an alert.
- **Auto-close on recovery.** List open `refresh-failure` issues, extract their keys, and **close**
  any whose key is *not* in this run's failures (it resolved cleanly), with a comment
  "resolved as of <run>, now serving <version>". This makes the open-issue set == the currently-broken
  set, self-maintaining. Failures of **any class** count, since a timeout is not a recovery. So does
  the report's `unchecked` list: keys that resolved while something the config names timed out or was
  refused. Until 2026-12-21 the gate only asked whether it would open the same title again, so a
  timeout closed #70 and a mass outage closed #49-52, all as "Resolved".
- **Mass-outage:** if the regression count trips the §2 threshold, open/append a single
  "multiple sources regressed" issue instead of one per key.
- **Transient failures:** no issue, no per-source red. (They remain visible in the step summary.)
- **Never-resolved (non-regression) structural failures:** no issue here — surfaced by
  `distro-iso-feed-audit` / `--dry-run` at add time.

---

## 6. Determinism & separation constraints (do not violate)

- **No committed failure/health state.** Persistence of "which sources are currently broken" lives
  in the **GitHub issues** (an open `refresh-failure` issue *is* the flag), not in a tracked file.
  The report goes to `$RUNNER_TEMP`, never `git add`-ed. This preserves the invariant that a commit
  means "a distro moved" and that a nothing-moved run makes no commit. (A committed health file with
  a per-run failure counter would commit nightly for a persistently-broken source — the exact bug to
  avoid.)
- **Do not bump the feed `schema`.** The report is operational, not the feed format.
- **Python emits structured data; the workflow does GitHub glue and policy.** `run_refresh` writes
  the report and renders; the issue/gate logic is a workflow step. Mirrors the existing `discover` →
  `create-pull-request` split, and keeps the Python unit-testable.

---

## 7. Edge cases / don'ts

- A GitHub API failure in the issue step must **not** mask a regression (still exit non-zero) nor
  invent one (don't fail a clean run because `gh` errored) — gate on the report, treat filing as
  best-effort.
- Don't escalate the catastrophic all-fail case as N per-source issues — `run_refresh` already
  returns 1 and aborts commit there; the mass-outage guard covers the partial version.
- Don't reopen a just-closed issue on a flaky boundary — recovery-close should key on "resolved
  cleanly this run", and a re-break next run legitimately reopens (that's correct, not noise, because
  it means it actually broke again).
- The gate/issue step must be `always()` so it runs after a render that returned 0-with-regressions
  *and* so recovery-close runs on fully-passing days.

---

## 8. Tests

- **Classification** (pure, high-value): feed `diagnose()` fixtures for each outcome and assert the
  `failure_class` — especially the reachable-empty (structural) vs unreachable (transient) split, and
  the exception-type split in the top-level except.
- **Regression flag**: a failure for a key present in a fixture `state.json` → `regression: true`;
  absent → `false`.
- **Report schema**: assert the JSON shape is stable (a consumer/workflow depends on it).
- **Gate decision** (can be a small pure function fed the report): ≥1 structural regression →
  non-zero; only transient / only never-resolved → zero; count over threshold → mass-outage mode.
- The `gh`/issues glue is workflow bash — cover the decision logic in Python and keep the API calls
  thin enough to eyeball.

---

## 9. Non-goals

- No paging/webhook integrations (issue + failing check is the surface; a webhook can consume the issue
  later if wanted).
- No committed health/metrics file, no `schema` change, no per-run timestamps in the tree.
- No change to feed isolation — a regression still degrades to stale-not-empty, and a missing
  sidecar still publishes; escalation is purely additive signal.
- No N-day threshold logic — the structural/transient classification replaces it. (If a
  persistently-*transient* source ever needs catching, revisit; today the reachable-empty→structural
  refinement already routes "moved endpoint" into the escalating class.)
