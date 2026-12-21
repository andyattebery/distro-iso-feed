"""Daily refresh: resolve every configured variant, update state, render.

Failure isolation is the whole point of the try/except: one dead mirror must never
abort the run, and a resolver returning None must never remove an entry. The feed
degrades to *stale*, never to *empty*.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import re
import sys
from collections.abc import Sequence
from pathlib import Path

from . import audit, docs, escalate, feed, select
from .client import Client
from .config import load
from .escalate import Failure, Pin, Report, SigningFailure
from .gpgverify import gpg_available
from .listers import _HREF, autoindex
from .models import Release, Variant
from .signing import (
    DEFERRED,
    REJECTED,
    VERIFIED,
    SigningOutcome,
    pinned_fingerprint,
    verify_signing_key,
)
from .state import Record, State
from .strategies import REGISTRY
from .strategies.integrity import SumsUnavailable, expects_checksum
from .strategies.torrent import TorrentMissing, attach_torrent
from .tokens import from_filename

log = logging.getLogger("distro-iso-feed")

ROOT = Path(__file__).resolve().parents[2]
CONFIG = ROOT / "config" / "sources.yaml"
STATE = ROOT / "state" / "state.json"
FEED_DIR = ROOT / "feed"
CATALOG = ROOT / "docs" / "catalog.md"


def _selected(variants: list[Variant], only: str | None) -> list[Variant]:
    if not only:
        return variants
    if ":" in only:
        return [v for v in variants if v.key == only]
    return [v for v in variants if v.distro == only]


# Moved to `escalate` (it fills `Failure.endpoint`, and `audit` needs it too -- importing it from
# here would cycle, since this module imports `audit`). Re-exported so callers and tests that
# reach for `run_refresh.endpoint_of` keep working.
endpoint_of = escalate.endpoint_of


# Moved to `escalate` so `audit`'s resolve check classifies identically -- two classifiers for
# "did this exception mean the mirror or the config?" is exactly how they drift.
_exc_class = escalate.exc_class

_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def _served(r) -> str:
    """Name the page a listing that came back empty was actually served.

    A 200 alone cannot tell an autoindex that lost its entries from a placeholder, an interstitial,
    or a redirect that landed somewhere unexpected -- and those have opposite fixes. Where the fetch
    landed, its size, its title and the first hrefs the listers would have read can. Without this,
    `ubuntu:*:aarch64`'s 2026-10-14 failure at `cdimage.ubuntu.com/releases/` stayed undiagnosable:
    it resolved from a laptop hours later, and nothing recorded what the runner had been given.
    """
    parts = [f"{len(r.content)} bytes"]
    if (m := _TITLE.search(r.text)) and (title := " ".join(m.group(1).split())[:80]):
        parts.append(f'title "{title}"')
    links = _HREF.findall(r.text)[:5]
    parts.append("links: " + (", ".join(links) if links else "none"))
    return f"served {r.url} ({'; '.join(parts)})"


def diagnose(
    strategy,
    variant: Variant,
    params: dict,
    client: Client,
    attempt_class: str = escalate.STRUCTURAL,
) -> Failure:
    """Say *why* a variant failed AND classify it, because the two causes have opposite fixes and
    only one should escalate. Re-lists and reads the `Client` trace for the outcome of that fetch --
    a 404/200-empty is structural (the page moved or changed), a timeout/5xx transient. The
    candidates the endpoint lists *now* are carried so a fix can see what upstream renamed. Costs
    one extra listing, only for a variant that already failed.

    `attempt_class` classifies the trace of the *resolve* that actually failed, which is a different
    fetch from this one. It matters only in the terminal `resolver-none` branch -- the one branch
    with no structural evidence of its own: the listing arrived non-empty, and either the config
    still selects an artifact and extracts its token, or (the 61 `json_api`/`stable_symlink`
    variants that configure no `match`) there was no selection to check. Nothing there contradicts
    the attempt's own failed fetch, so it decides. `debian:netinst` on 2026-08-28 lost three tries
    to `Network is unreachable`, re-listed cleanly 3s later, and was filed as a structural
    regression on the strength of the retry that worked.
    """
    key, endpoint = variant.key, endpoint_of(params)
    repro = f"uv run distro-iso-feed-refresh --dry-run --only {key} -v"

    def mk(reason, cause, cls, status=None, cands=None):
        return Failure(
            key=key, reason=reason, failure_class=cls, cause=cause, endpoint=endpoint,
            status=status, observed_candidates=cands or [], repro=repro,
        )  # fmt: skip

    mark = len(client.trace)  # only the outcomes of THIS diagnose's fetch, not the whole run
    before = client.last  # likewise: a page an earlier fetch was served is not this endpoint's
    try:
        candidates = strategy.candidates(variant.distro, params, client)
    except Exception as exc:
        return mk(f"lister raised {type(exc).__name__}: {exc}", "lister-raised", _exc_class(exc))

    outcomes = [o for _, o in client.trace[mark:]]
    fclass = escalate.classify_outcomes(outcomes)
    status = outcomes[-1] if outcomes else None
    names = [c.name for c in candidates]

    if not candidates:
        if fclass == escalate.TRANSIENT:
            return mk(f"listing unreachable ({status}): {endpoint}", "unreachable", fclass, status)
        served = f"; {_served(client.last)}" if client.last is not before else ""
        return mk(
            f"listing empty, endpoint reachable ({status}): {endpoint}{served}",
            "reachable-empty", escalate.STRUCTURAL, status, names,
        )  # fmt: skip

    match = params.get("match")
    if match:
        chosen = select.choose(
            names,
            match=match,
            ignore=params.get("ignore", ()),
            version_pattern=params.get("version_pattern"),
            sort_pattern=params.get("sort_pattern"),
        )
        if not chosen:
            sample = ", ".join(names[:3])
            return mk(
                f"listed {len(names)} candidates, none matched `{match}` (e.g. {sample})",
                "none-matched", escalate.STRUCTURAL, status, names,
            )  # fmt: skip

        pattern = params.get("version_pattern")
        if pattern and not from_filename(chosen.rsplit("/", 1)[-1], pattern):
            return mk(
                f"matched `{chosen}` but `version_pattern` extracted no token",
                "no-token", escalate.STRUCTURAL, status, names,
            )  # fmt: skip

    # Nothing above found anything wrong: the listing arrived, and any configured selection still
    # works. So if the resolve's own fetch failed on the network, that IS the explanation -- do not
    # escalate a mirror blip that had already healed by the time this line ran. `none-matched` and
    # `no-token` are deliberately NOT downgraded: their evidence is positive and holds whatever the
    # network did, and swallowing one because a blip landed in the same run is the worse failure.
    if attempt_class == escalate.TRANSIENT:
        return mk(
            f"resolve's fetch failed transiently; re-listing returned {len(names)} candidates "
            f"at {endpoint} -- entry left untouched, retried next run",
            "attempt-transient", escalate.TRANSIENT, status, names,
        )  # fmt: skip

    return mk(
        f"resolver returned None; {len(names)} candidates at {endpoint}",
        "resolver-none", escalate.STRUCTURAL, status, names,
    )  # fmt: skip


def _last_miss(attempt: list) -> tuple[str, int] | None:
    """The last `(url, status)` in a trace slice that came back 4xx or worse."""
    return next((e for e in reversed(attempt) if isinstance(e[1], int) and e[1] >= 400), None)


def _timed_out(attempt: list) -> bool:
    """Did any fetch in this trace slice end in a network failure? The last outcome per URL: the
    trace keeps every attempt, and a file that landed on its second try did arrive."""
    return escalate.classify_outcomes(list(dict(attempt).values())) == escalate.TRANSIENT


def _beside(
    strategy, variant: Variant, params: dict, client: Client, release: Release
) -> list[str]:
    """What upstream lists beside the artifact, so a rename shows at a glance. Costs a listing or
    two, only for a variant already short of something.

    Files sharing the artifact's stem first. If there are none, the artifact itself may have been
    renamed, or the strategy lists no files at all (a fixed URL), so read the directory it lives
    in and show its ISOs: Aurora's new names shared nothing with the old one.
    """
    filename = release.filename
    stem = filename.rsplit(".", 1)[0]
    try:
        listed = strategy.candidates(variant.distro, params, client)
        names = {c.name.rsplit("/", 1)[-1] for c in listed}
        if beside := sorted({n for n in names if stem in n} - {filename}):
            return beside
        if release.download_url:
            parent = release.download_url.rsplit("/", 1)[0] + "/"
            names |= {c.name for c in autoindex(client, parent)}
    except Exception:  # a courtesy for the issue body; never a reason to lose the failure itself
        return []
    return sorted(n for n in names if ".iso" in n.lower() and n != filename)


def _sidecar_failure(
    strategy,
    variant: Variant,
    params: dict,
    client: Client,
    release: Release,
    reason: str,
    url: str | None,
    status: int | str | None,
    cause: str = escalate.CAUSE_SIDECAR_MISSING,
) -> Failure:
    """A file the config names did not arrive. Always structural: a transient miss never gets here,
    and a timeout on some other file in this attempt says nothing about this one."""
    return Failure(
        key=variant.key,
        reason=f"`{release.filename}`: {reason}",
        failure_class=escalate.STRUCTURAL,
        cause=cause,
        endpoint=url or endpoint_of(params),
        status=status,
        observed_candidates=_beside(strategy, variant, params, client, release),
        repro=f"uv run distro-iso-feed-refresh --dry-run --only {variant.key} -v",
    )


def _missing_proof(
    client: Client, release: Release, params: dict, signing, resolved: list
) -> tuple[str, str | None, int | str | None] | None:
    """`(reason, url, status)` for what the config names that this release arrived without.

    `resolved` is the trace of the resolve, whose last fetch is the checksum file. A signing
    `REJECTED` has already said so, with its own issue. An unpinned `sig` is the one file nothing
    else fetches, so without this the feed publishes a URL nobody has looked at.
    """
    if signing is not None and signing.verdict == REJECTED:
        return None
    if expects_checksum(params) and not release.checksum:
        url, status = resolved[-1] if resolved else (None, None)
        if status == 200:
            return "configured checksum file does not list it", url, status
        return "configured checksum did not arrive", url, status
    if params.get("sig") and not params.get("signing_key") and release.signature_url:
        url = release.signature_url
        mark = len(client.trace)
        r = client.get_cached(url)
        if r is not None and r.content:
            return None
        outcomes = [o for _, o in client.trace[mark:]]
        if escalate.classify_outcomes(outcomes) == escalate.TRANSIENT:
            return None  # a sick mirror says nothing about the config; retried next run
        return "configured signature did not arrive", url, outcomes[-1] if outcomes else 200
    return None


def _enrich(f: Failure, variant: Variant, state: State) -> Failure:
    """Add the 'was it resolving before' facts from state -- the regression flag + how stale."""
    rec = state.records.get(variant.key)
    f.regression = rec is not None
    if rec:
        f.last_good_version = rec.version
        f.last_good_seen = rec.seen
    return f


def _verified_to_keep(
    state: State, release: Release, payload: str, signing: SigningOutcome, key_conf: dict
) -> Record | None:
    """The gpg-verified record this run must not overwrite with something the pin did not vouch
    for, or None. The rule: never replace a verified release with an unverified one.

    * Same artifact, any verdict short of VERIFIED: keep the record. Rewriting it in place
      (`enrich`) strips the pin it earned -- on 2026-09-21 a keyserver blip did that to 118
      variants (142 pinned -> 24, back to 142 the next day).
    * A new artifact the gate REJECTED -- evidence against it: keep the old one. This is what kept
      Parrot's staged, unsigned, md5-only 7.4 from replacing a pinned sha512 7.3.
    * A new artifact the gate could not check (DEFERRED, a blip): keep the old one and retry next
      run -- unless it sits at the SAME URL (a stable symlink, a respin), where the old checksum
      would no longer match the bytes behind it and holding would break every download.

    Only a record pinned to the key the config pins *now* counts: after a deliberate fingerprint
    bump the old record vouches for nothing this run checks, so it never holds.
    """
    if signing.verdict == VERIFIED:
        return None
    kept = state.records.get(release.state_key)
    if kept is None or kept.release.signing_key_fingerprint != pinned_fingerprint(key_conf):
        return None
    if not state.is_new(release, payload) or signing.verdict == REJECTED:
        return kept
    return None if release.primary_url == kept.release.primary_url else kept


def _refused_recheck(release: Release, kept: Record | None, signing: SigningOutcome) -> bool:
    """A 403 re-checking the release the feed already carries, gpg-verified: a host refusing this
    client, not evidence about the release. clonezilla.org's CDN refuses some runners (#38, #39,
    #64), and every time the record it would have protected was already in the feed, verified when
    the feed first published it. There is nothing to hold and nothing to report, so it stays.

    Narrow on purpose. Only a 403: a 404 is the cheapest way to strip a signature, and bytes that
    arrived are judged by gpg alone (`status` is None for those). Only the same version at the same
    URL, with a checksum that is unchanged or never arrived: anything that moved is unverified. A
    NEW release refused this way still escalates (#42), because that is when it costs the feed.
    """
    if kept is None or signing.verdict != REJECTED or signing.status != 403:
        return False
    if (release.version, release.primary_url) != (kept.version, kept.release.primary_url):
        return False
    return release.checksum in (None, kept.release.checksum)


def _row(key: str, release: Release, verify: str | None = None) -> str:
    """One dry-run line: the artifact the feed carries, never a status code."""
    return (
        f"{key:38} {release.version:28} "
        f"{verify or release.verify:8} {release.checksum_algo or '-':7} {release.filename}"
    )


def write_summary(
    path: Path,
    *,
    changed: list[str],
    failed: list[Failure],
    total: int,
    held: Sequence[tuple[str, str, str, str | None]] = (),
    dry_run: bool = False,
    retired: Sequence[str] = (),
) -> None:
    """A run that commits nothing must still leave evidence of what it saw.

    Without this, a day on which forty sources broke looks exactly like a day on
    which nothing was released: passing, silent, no commit. The run record is the
    receipt, so it carries the health of every source and, for each failure, enough
    to act on without re-running anything locally first. The `Class`/`Was resolving`
    columns say which failures are just stale-and-retrying vs which opened an issue.
    """
    lines = [
        "## distro-iso-feed-refresh" + (" (dry run)" if dry_run else ""),
        "",
        f"- resolved: **{total - len(failed)}/{total}**",
        f"- unresolved: **{len(failed)}**",
    ]
    if not dry_run:
        lines.insert(3, f"- changed: **{len(changed)}**")
    lines.append("")

    if changed:
        lines += ["### Changed", ""] + [f"- `{c}`" for c in sorted(changed)] + [""]

    if retired:
        lines += ["### Retired", "", "No longer configured, so dropped from the feed.", ""]
        lines += [f"- `{key}`" for key in sorted(retired)] + [""]

    if failed:
        lines += [
            "### Unresolved",
            "",
            "Entries are left untouched, so the feed is stale for these, not empty, unless the row "
            "says a file is missing, which publishes anyway. A structural failure that was "
            "resolving opens an issue; a transient one just retries.",
            "",
            "| Variant | Class | Was resolving | Why | Reproduce |",
            "|---|---|---|---|---|",
        ]
        for f in sorted(failed, key=lambda f: f.key):
            lines.append(
                f"| `{f.key}` | {f.failure_class} | {'yes' if f.regression else 'no'} "
                f"| {f.reason} | `{f.repro}` |"
            )
        lines += [""]

    if held:
        lines += [
            "### Held",
            "",
            "Kept at the last gpg-verified release: the new one did not verify this run. One the "
            "gate REJECTED opened an issue; one it could not check is retried next run.",
            "",
            "| Variant | Kept | Not published | Why |",
            "|---|---|---|---|",
        ]
        for key, kept, new, why in sorted(held):
            lines.append(f"| `{key}` | {kept} | {new} | {why or '-'} |")
        lines += [""]

    if dry_run:
        lines += ["_Dry run: nothing written, nothing committed._", ""]
    elif not changed and not failed and not held and not retired:
        lines += ["_Nothing moved upstream; no commit._", ""]

    with path.open("a", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def _write_report(
    path: Path,
    sources: list,
    selected_distros: set[str],
    failures: list[Failure],
    signing_failures: list[SigningFailure],
    unchecked: list[str],
    total: int,
) -> None:
    """The machine-readable failure inventory the workflow's escalation gate consumes. Pins come
    from `audit.pins` (a pure offline config scan) over the selected distros -- a standing config
    smell surfaced alongside the run's resolve/signing failures. Never committed (temp path)."""
    pins = [
        Pin(
            key=f"{finding.distro}:{finding.subject}",
            detail=finding.detail,
            page_url=source.page_url,
        )
        for source in sources
        if source.name in selected_distros
        for finding in audit.pins(source)
    ]
    report = Report(
        total=total,
        resolved=total - len(failures),
        failures=failures,
        pins=pins,
        signing_key_failures=signing_failures,
        unchecked=unchecked,
    )
    path.write_text(
        json.dumps(report.to_json(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="distro-iso-feed-refresh")
    parser.add_argument("--dry-run", action="store_true", help="resolve and print; write nothing")
    parser.add_argument("--only", metavar="DISTRO[:VARIANT]", help="restrict to one distro/variant")
    parser.add_argument("--summary", metavar="FILE", help="append a markdown run summary")
    parser.add_argument("--report", metavar="FILE", help="write the machine-readable report")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s %(message)s",
    )

    defaults, sources = load(CONFIG, set(REGISTRY))
    all_variants = [v for s in sources for v in s.variants]
    page_urls = {s.name: s.page_url for s in sources}
    variants = _selected(all_variants, args.only)
    if not variants:
        log.error("no variants matched --only %s", args.only)
        return 2

    state = State.load(STATE)
    # Against every configured variant, not the `--only` selection: narrowing what resolves must
    # not read as retiring everything else.
    retired = state.prune({v.key for v in all_variants})
    if retired:
        log.info("retired, no longer configured: %s", ", ".join(retired))
    failures: list[Failure] = []
    signing_failures: list[SigningFailure] = []
    unchecked: set[str] = set()  # resolved, but something could not be checked (`escalate.Report`)
    changed: list[str] = []
    held: list[tuple[str, str, str, str | None]] = []  # (key, kept, not published, why)

    if not gpg_available():
        log.warning(
            "gpg/gpgv not on PATH -- signing-key verification skipped; gpg-verified "
            "entries stay as they are, and their new releases wait for a run that has gpg"
        )

    with Client(defaults["user_agent"]) as client:
        for variant in variants:
            strategy = REGISTRY[variant.strategy]()
            params = dict(variant.params)
            params.setdefault("page_url", page_urls.get(variant.distro))
            params.setdefault("label", variant.label)
            # Mark before the attempt: `diagnose` re-fetches, so without this slice the only
            # trace it can read is its own retry's -- and a retry that succeeds classifies a
            # network failure as a content regression.
            attempt_mark = len(client.trace)
            try:
                release = strategy.resolve(variant.distro, variant.name, params, client)
            except Exception as exc:  # a strategy must not take the run down with it
                f = Failure(
                    key=variant.key,
                    reason=f"resolver raised {type(exc).__name__}: {exc}",
                    failure_class=_exc_class(exc),
                    cause="resolver-raised",
                    endpoint=endpoint_of(params),
                    repro=f"uv run distro-iso-feed-refresh --dry-run --only {variant.key} -v",
                )
                log.warning("%s: %s", variant.key, f.reason)
                failures.append(_enrich(f, variant, state))
                continue

            if release is None:
                # Costs one extra listing, and only for variants that already failed.
                attempt = client.trace[attempt_mark:]
                attempt_class = escalate.classify_outcomes([o for _, o in attempt])
                f = _enrich(
                    diagnose(strategy, variant, params, client, attempt_class), variant, state
                )
                # diagnose re-lists, which for a fixed URL proves nothing. The attempt knows which
                # file actually failed: #30 named a directory, status None, over a 404'd sidecar.
                if f.cause == "resolver-none" and (miss := _last_miss(attempt)):
                    f.endpoint, f.status = miss
                log.warning("%s: %s (entry left untouched)", variant.key, f.reason)
                failures.append(f)
                continue

            resolved = client.trace[attempt_mark:]

            # A co-located `.torrent` is a second retrieval channel on the same entry,
            # not a separate resolve. Attach it (or leave the ISO untouched) before
            # the change token is computed -- these sources all carry an ISO checksum,
            # so the token is the ISO's hash and the torrent cannot move it.
            if params.get("torrent"):
                try:
                    release = attach_torrent(client, release, params)
                except TorrentMissing as exc:
                    # The ISO publishes regardless: a bad torrent never holds back a good download.
                    release = exc.release
                    cause = (
                        escalate.CAUSE_SIDECAR_TAMPERED
                        if exc.tampered
                        else escalate.CAUSE_SIDECAR_MISSING
                    )
                    f = _sidecar_failure(
                        strategy, variant, params, client, release, exc.reason, exc.url,
                        exc.status, cause,
                    )  # fmt: skip
                    log.warning("%s: %s", variant.key, f.reason)
                    failures.append(_enrich(f, variant, state))
                except SumsUnavailable as exc:
                    # This call sits OUTSIDE the resolver try/except above, so an escaping
                    # exception would take the whole run down. The torrent's own sums file is
                    # a second sidecar and can time out independently of the ISO's -- a missing
                    # torrent hash is metadata loss, not correctness loss, so keep the release
                    # exactly as resolved rather than failing the variant.
                    log.warning("%s: torrent not attached: %s", variant.key, exc)

            # Prove the GPG chain before publishing the pinned key. A REJECTED signature
            # drops the claim from the release; a transient/gpg-absent run leaves it as
            # resolved. Runs before the token, but cannot move it: the token is the checksum,
            # infohash or URL digest (tails publishes no checksum), and the gate touches none.
            signing = None
            if params.get("signing_key"):
                signing = verify_signing_key(client, release, params)
                release = signing.release

            # `hash` = the published checksum when there is one, else the infohash,
            # else a digest of the resolved artifact identity. Catches a respin whose
            # version froze. The infohash outranks a URL digest because AnduinOS's
            # torrent URL carries the version tag: a rebuild at the same version
            # moves the infohash and nothing else, which is exactly the case this
            # fallback exists to catch. It also has to cope with `download_url` being
            # None, which a torrent-only release always is.
            url_digest = hashlib.sha256(release.primary_url.encode()).hexdigest()
            payload = release.checksum or release.info_hash or url_digest

            kept = None
            if signing is not None:
                kept = _verified_to_keep(state, release, payload, signing, params["signing_key"])
                if signing.verdict == DEFERRED:
                    unchecked.add(variant.key)
                if _refused_recheck(release, kept, signing):
                    unchecked.add(variant.key)
                    log.warning(
                        "%s: %s -- %s is unchanged and gpg-verified; left as it is",
                        variant.key, signing.reason, kept.version,
                    )  # fmt: skip
                    if args.dry_run:
                        print(_row(variant.key, kept.release))
                    continue
                if signing.verdict == REJECTED:
                    if kept:
                        log.warning(
                            "%s: %s -- kept %s (gpg-verified); %s is not published",
                            variant.key, signing.reason, kept.version, release.version,
                        )  # fmt: skip
                    else:
                        log.warning(
                            "%s: %s -- dropped the gpg claim (verify now %s)",
                            variant.key, signing.reason, release.verify,
                        )  # fmt: skip
                    sk = params["signing_key"]
                    signing_failures.append(
                        SigningFailure(
                            key=variant.key,
                            reason=signing.reason or "pin no longer verifies",
                            cause=signing.cause,
                            pinned_fpr=str(sk.get("fingerprint")),
                            actual_signer_fpr=signing.signer,
                            key_url=sk.get("url"),
                            covers=sk.get("covers"),
                            page_url=params.get("page_url"),
                            held_version=kept.version if kept else None,
                        )
                    )

            missing = _missing_proof(client, release, params, signing, resolved)
            if missing:
                f = _sidecar_failure(strategy, variant, params, client, release, *missing)
                log.warning("%s: %s", variant.key, f.reason)
                failures.append(_enrich(f, variant, state))

            # A torrent or signature that timed out is skipped without a failure, and unseen.
            if _timed_out(client.trace[attempt_mark:]):
                unchecked.add(variant.key)

            if kept is not None:
                # The record stays exactly as it is. Only a *new* release left unpublished makes
                # the feed stale on purpose, so only that is worth a line in the run's receipt.
                if state.is_new(release, payload):
                    # A respin keeps its version; only its hash tells the two releases apart.
                    new = release.version
                    if new == kept.version:
                        new = f"{new} (new hash {payload[:12]})"
                    held.append((variant.key, kept.version, new, signing.reason))
                    log.info("%s: kept %s; %s waits until it verifies", variant.key,
                             kept.version, new)  # fmt: skip
                    if args.dry_run:
                        print(_row(variant.key, kept.release, "held"), f"[not published: {new}]")
                elif args.dry_run:
                    print(_row(variant.key, kept.release))
                continue

            if missing:
                # A new release publishes anyway. The same release keeps what it has: replacing it
                # would strip a good checksum and re-notify subscribers about nothing new.
                current = state.records.get(variant.key)
                if current and current.version == release.version and current.release.checksum:
                    if args.dry_run:
                        print(_row(variant.key, current.release))
                    continue

            if args.dry_run:
                # Print the artifact, never a status code: a 200 is what misled the
                # design of this project four separate times.
                print(_row(variant.key, release))
                continue

            if state.update(release, payload):
                changed.append(f"{variant.key} → {release.version}")
                log.info("%s: %s", variant.key, release.version)
            elif state.enrich(release, keep_torrent=bool(params.get("torrent"))):
                # Same release, new metadata (a torrent attached to a known ISO).
                # `seen` is preserved, so no feed timestamp moves and no reader
                # re-notifies; state.save/feed.render below always run.
                changed.append(f"{variant.key} +torrent")
                log.info("%s: enriched (metadata only)", variant.key)

    # Write the report before any return -- the gate needs it even on the all-failed path.
    if args.report:
        _write_report(
            Path(args.report),
            sources,
            {v.distro for v in variants},
            failures,
            signing_failures,
            sorted(unchecked),
            len(variants),
        )

    if args.dry_run:
        log.info("%d resolved, %d failed", len(variants) - len(failures), len(failures))
        if args.summary:
            write_summary(
                Path(args.summary),
                changed=[],
                failed=failures,
                total=len(variants),
                held=held,
                dry_run=True,
                retired=retired,
            )
        return 1 if failures and len(failures) == len(variants) else 0

    state.save(STATE)
    feed.render(state, FEED_DIR)
    docs.render(sources, state, CATALOG)
    log.info("%d changed, %d failed, %d entries", len(changed), len(failures), len(state.records))

    if args.summary:
        write_summary(
            Path(args.summary),
            changed=changed,
            failed=failures,
            total=len(variants),
            held=held,
            retired=retired,
        )

    # Individual failures are normal and must never fail the run -- that is what
    # failure isolation is for. Every source failing is not a source problem; it is
    # a broken runner, a dead network, or a bad deploy, and it must be loud.
    if failures and len(failures) == len(variants):
        log.error(
            "every source failed (%d/%d); refusing to call this a healthy run",
            len(failures),
            len(variants),
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
