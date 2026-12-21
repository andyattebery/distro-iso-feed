"""The escalation surface: classification, the pure gate, and the report `run_refresh` writes.

The GPG signer lead is in test_signing_key; the diagnose classification is in test_feed_state_config.
Here: `classify_outcomes` + `plan_escalation` (pure, no gpg/network) and one end-to-end that drives
`run_refresh.main --dry-run --report` over a temp config so the report shape, regression flag, and
observed-candidates are exercised together.
"""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from conftest import FakeClient, autoindex_html
from distro_iso_feed import escalate, run_gate, run_refresh
from distro_iso_feed.audit import Reason
from distro_iso_feed.escalate import (
    Failure,
    Pin,
    Report,
    SigningFailure,
    classify_outcomes,
    plan_escalation,
)
from distro_iso_feed.models import Release, Variant
from distro_iso_feed.signing import DEFERRED, REJECTED, SigningOutcome
from distro_iso_feed.state import State
from test_torrents import benc

# --------------------------------------------------------------------- classification


def test_classify_outcomes_transient_only_on_a_failed_request():
    assert classify_outcomes([200]) == "structural"  # reachable, wrong/absent content
    assert classify_outcomes([404]) == "structural"  # moved/removed, not a network problem
    assert classify_outcomes([200, 404]) == "structural"  # parent ok, subdir gone
    assert classify_outcomes(["ConnectTimeout"]) == "transient"  # network
    assert classify_outcomes([503]) == "transient"  # server error, exhausted retries
    assert classify_outcomes([200, "ReadTimeout"]) == "transient"  # any failed leg -> transient
    assert classify_outcomes([]) == "structural"  # nothing recorded -> don't swallow a break


# ------------------------------------------------------------------------- the gate


def _report(**kw) -> dict:
    return Report(**kw).to_json()


# ------------------------------------------------------------------------- audit issues


def _finding(reason="SKIPPED_RELEASE", subject="default", distro="leap", detail="`x.iso` no sum"):
    return {"distro": distro, "reason": reason, "subject": subject, "detail": detail}


def _issue(number, title, label="audit-finding"):
    return {"number": number, "title": title, "labels": [{"name": label}]}


def test_audit_issues_open_one_per_finding_with_what_to_do():
    plan = escalate.plan_audit_issues(
        [
            _finding(),
            _finding("SKIPPED_RELEASE", "iso", "tails", "`7.15.1` serves nothing"),
            _finding("UNEXPLAINED", "bigscreen", "kde-neon", "`bigscreen`"),
        ],
        [],
    )
    by_title = {i["title"]: i for i in plan["to_open"]}
    assert set(by_title) == {
        "audit SKIPPED_RELEASE: leap:default",
        "audit SKIPPED_RELEASE: tails:iso",
        "audit UNEXPLAINED: kde-neon:bigscreen",
    }
    assert {i["label"] for i in plan["to_open"]} == {"audit-finding"}
    body = by_title["audit SKIPPED_RELEASE: leap:default"]["body"]
    assert "`x.iso` no sum" in body
    assert "## To resolve" in body
    assert "`index`" in body  # says what to change, for this finding
    assert "distro-iso-feed-audit --only leap" in body
    assert plan["to_close"] == []


def test_audit_issues_stay_open_and_close_when_the_finding_clears():
    title = "audit SKIPPED_RELEASE: leap:default"
    still = escalate.plan_audit_issues([_finding()], [_issue(7, title)])
    assert still == {"to_open": [], "to_close": []}
    cleared = escalate.plan_audit_issues([], [_issue(7, title)])
    assert cleared == {"to_open": [], "to_close": [{"number": 7, "title": title}]}


def test_audit_gate_ignores_refresh_issues_and_the_refresh_gate_ignores_audit_ones():
    refresh = _issue(1, "refresh failure: a:b", "refresh-failure")
    audit = _issue(2, "audit SKIPPED_RELEASE: a:b")
    assert escalate.plan_audit_issues([], [refresh])["to_close"] == []
    assert plan_escalation(_report(total=1), [audit])["to_close"] == []


def test_audit_issues_collapse_above_the_mass_threshold():
    """A broken parser must not open fifty issues. The count is in the title, so a seventh finding
    replaces the issue and pings, rather than leaving a stale list open."""
    many = [_finding(subject=f"v{i}") for i in range(escalate.MASS_OUTAGE_THRESHOLD + 1)]
    plan = escalate.plan_audit_issues(many, [_issue(9, "audit SKIPPED_RELEASE: leap:default")])
    assert len(plan["to_open"]) == 1
    assert "leap:v0" in plan["to_open"][0]["body"]
    assert [i["number"] for i in plan["to_close"]] == [9]

    opened = _issue(10, plan["to_open"][0]["title"])
    assert escalate.plan_audit_issues(many, [opened]) == {"to_open": [], "to_close": []}

    more = many + [_finding(subject="v99")]
    moved = escalate.plan_audit_issues(more, [opened])
    assert len(moved["to_open"]) == 1 and "leap:v99" in moved["to_open"][0]["body"]
    assert [i["number"] for i in moved["to_close"]] == [10]


def test_audit_issues_count_issues_not_arches():
    """A finding carries the variant, not the arch, so one Rocky rename is 15 findings and 3 titles:
    three real issues, not a "broken check" that closes everything else."""
    findings = [_finding(subject=s) for s in ("boot", "dvd", "minimal") for _ in range(5)]
    plan = escalate.plan_audit_issues(findings, [])
    assert len(plan["to_open"]) == 3


def test_audit_issues_keep_every_arch_in_one_issue():
    """A finding names a variant, not an arch. Taking only the last detail would hide which arch is
    affected, and "remove the variant" could then delete an arch that is fine."""
    plan = escalate.plan_audit_issues(
        [_finding(detail="`2.0` nothing (x86_64)"), _finding(detail="`2.0` nothing (aarch64)")], []
    )
    assert len(plan["to_open"]) == 1
    body = plan["to_open"][0]["body"]
    assert "(x86_64)" in body and "(aarch64)" in body


def test_every_finding_that_opens_an_issue_says_what_to_do():
    assert {r.value for r in Reason if r.opens_issue} == set(escalate._AUDIT_RESOLVE)


def test_gate_plans_audit_issues_from_an_audit_report(tmp_path, capsys):
    report = tmp_path / "audit.json"
    report.write_text(json.dumps({"findings": [_finding()]}))
    assert run_gate.main(["--audit", "--report", str(report)]) == 0
    plan = json.loads(capsys.readouterr().out)
    assert [i["title"] for i in plan["to_open"]] == ["audit SKIPPED_RELEASE: leap:default"]
    assert "exit_code" not in plan  # audit issues never decide a job's result


def test_a_regression_issue_says_when_the_version_appeared():
    """`seen` only moves on a change, so it dates the version, not the last good resolve: #29 said
    "last resolved 2026-09-05" about a variant that went on resolving until November."""
    f = Failure(
        "a:b", "none matched", "structural", "none-matched", regression=True,
        last_good_version="1.0", last_good_seen="2026-09-05T10:42:09+00:00",
    )  # fmt: skip
    body = plan_escalation(_report(total=1, failures=[f]), [])["to_open"][0]["body"]
    assert "first seen 2026-09-05" in body
    assert "last resolved" not in body


def test_gate_opens_only_structural_regressions_signing_and_pins():
    report = _report(
        total=5,
        failures=[
            Failure("nobara:kde", "none matched", "structural", "none-matched", regression=True),
            Failure("void:base", "timeout", "transient", "unreachable", regression=True),  # transient
            Failure("new:variant", "none matched", "structural", "none-matched", regression=False),  # never resolved
        ],
        signing_key_failures=[SigningFailure("qubes:iso", "signed by BBB now", "foreign-signer", actual_signer_fpr="BBB")],
        pins=[Pin("popos:intel:url", "literal `24.04` in `...`")],
    )
    plan = plan_escalation(report, open_issues=[])
    titles = {t["title"] for t in plan["to_open"]}
    assert titles == {
        "refresh failure: nobara:kde",   # structural + regression
        "refresh signing-key: qubes:iso",
        "refresh pin: popos:intel:url",
    }
    assert plan["exit_code"] == 1  # structural regression + signing failure are acute
    assert plan["to_close"] == [] and plan["mass_outage"] is False


def test_gate_pins_open_a_ticket_but_do_not_red_the_job():
    plan = plan_escalation(_report(total=1, pins=[Pin("d:v:url", "literal `1.0` in `...`")]), [])
    assert [t["title"] for t in plan["to_open"]] == ["refresh pin: d:v:url"]
    assert plan["exit_code"] == 0  # a standing config smell is a ticket, not a red job


def test_gate_transient_only_run_is_green_and_silent():
    report = _report(
        total=1,
        failures=[Failure("x:y", "timeout", "transient", "unreachable", regression=True)],
    )
    plan = plan_escalation(report, [])
    assert plan == {"exit_code": 0, "to_open": [], "to_close": [], "mass_outage": False}


def test_gate_closes_a_recovered_issue_on_a_clean_run():
    plan = plan_escalation(
        _report(total=5, resolved=5),
        open_issues=[
            {"number": 7, "title": "refresh failure: nobara:kde", "labels": [{"name": "refresh-failure"}]},
            {"number": 9, "title": "some unrelated issue", "labels": [{"name": "bug"}]},  # not ours
        ],
    )
    assert plan["exit_code"] == 0
    assert [c["number"] for c in plan["to_close"]] == [7]  # ours recovered; the unrelated one untouched


def _open(number: int, title: str, label: str) -> dict:
    return {"number": number, "title": title, "labels": [{"name": label}]}


def test_gate_keeps_an_issue_open_when_its_key_only_timed_out():
    """#70: clonezilla.org was unreachable on 2026-12-19, so the gate closed it as "Resolved" and
    the same problem came back a day later as #71. A timeout says nothing about a fix."""
    report = _report(
        total=1,
        failures=[Failure("x:y", "timeout", "transient", "unreachable", regression=True)],
    )
    plan = plan_escalation(report, [_open(70, "refresh failure: x:y", "refresh-failure")])
    assert plan == {"exit_code": 0, "to_open": [], "to_close": [], "mass_outage": False}


def test_gate_keeps_each_issue_open_when_a_mass_outage_takes_over():
    """#49-52: three more sources failed and tipped 4 into 7, so all four closed as "Resolved" and
    were filed again the next day. Collapsing changes how a failure is reported, not that it is."""
    fails = [
        Failure(f"d{i}:v", "none matched", "structural", "none-matched", regression=True)
        for i in range(7)
    ]
    signing = [
        SigningFailure(f"s{i}:v", "no signature", "unsigned", pinned_fpr="A" * 40) for i in range(7)
    ]
    plan = plan_escalation(
        _report(total=20, failures=fails, signing_key_failures=signing),
        [
            _open(49, "refresh failure: d0:v", "refresh-failure"),
            _open(50, "refresh signing-key: s0:v", "refresh-signing-key"),
            _open(51, "refresh failure: fixed:v", "refresh-failure"),
        ],
    )
    assert [c["number"] for c in plan["to_close"]] == [51]  # only the one that really recovered
    assert plan["mass_outage"] is True and len(plan["to_open"]) == 2


def test_gate_closes_a_resolve_issue_once_only_the_signature_fails():
    """The file arrived, so that issue is over; what is wrong now has its own."""
    plan = plan_escalation(
        _report(
            total=1,
            signing_key_failures=[SigningFailure("x:y", "no signature", "unsigned", pinned_fpr="A" * 40)],
        ),
        [_open(7, "refresh failure: x:y", "refresh-failure")],
    )
    assert [c["number"] for c in plan["to_close"]] == [7]
    assert [i["title"] for i in plan["to_open"]] == ["refresh signing-key: x:y"]


def test_gate_does_not_reopen_an_already_open_issue():
    report = _report(
        total=1,
        failures=[Failure("nobara:kde", "none matched", "structural", "none-matched", regression=True)],
    )
    open_issue = [{"number": 7, "title": "refresh failure: nobara:kde", "labels": [{"name": "refresh-failure"}]}]
    plan = plan_escalation(report, open_issue)
    assert plan["to_open"] == [] and plan["to_close"] == [] and plan["exit_code"] == 1  # still broken, no dupe


def test_gate_mass_outage_collapses_to_one_issue():
    fails = [
        Failure(f"d{i}:v", "none matched", "structural", "none-matched", regression=True)
        for i in range(8)
    ]
    plan = plan_escalation(_report(total=8, failures=fails), [])
    assert plan["mass_outage"] is True and plan["exit_code"] == 1
    assert len(plan["to_open"]) == 1  # one infra issue, not eight
    assert "8 sources regressed" in plan["to_open"][0]["title"]


def test_gate_mass_signing_failures_collapse_to_one_rotation_issue():
    """One key backs many variants -- 28 share Ubuntu's, 14 Debian's -- so a single rotation
    trips every one of them in the same run. That is one event, not N breaks."""
    sf = [
        SigningFailure(
            f"ubuntu-flavour-{i}:desktop", "signed by BBB now", "foreign-signer",
            actual_signer_fpr="BBB",
        )
        for i in range(8)
    ]
    plan = plan_escalation(_report(total=8, signing_key_failures=sf), [])
    assert plan["mass_outage"] is True and plan["exit_code"] == 1
    assert len(plan["to_open"]) == 1  # one rotation issue, not eight
    body = plan["to_open"][0]["body"]
    assert "8 pins stopped verifying" in plan["to_open"][0]["title"]
    assert "BBB" in body and "single key rotation" in body  # the shared signer is the lead
    assert "ubuntu-flavour-3:desktop" in body  # every affected key still named


def test_gate_mass_signing_with_different_signers_does_not_read_as_a_rotation():
    """N different new signers is not a simple rotation, and the body must not imply it is."""
    sf = [
        SigningFailure(
            f"d{i}:v", "signed by someone else", "foreign-signer", actual_signer_fpr=f"FPR{i}"
        )
        for i in range(8)
    ]
    plan = plan_escalation(_report(total=8, signing_key_failures=sf), [])
    body = plan["to_open"][0]["body"]
    assert "8 different" in body and "not" in body


def test_gate_signing_and_resolve_mass_outages_stay_separate_buckets():
    """Their bodies say different things; a merged ticket is unreadable. Counts must not sum."""
    fails = [
        Failure(f"d{i}:v", "none matched", "structural", "none-matched", regression=True)
        for i in range(8)
    ]
    sf = [
        SigningFailure(f"s{i}:v", "rotated", "foreign-signer", actual_signer_fpr="BBB")
        for i in range(8)
    ]
    plan = plan_escalation(_report(total=16, failures=fails, signing_key_failures=sf), [])
    titles = sorted(t["title"] for t in plan["to_open"])
    assert titles == [
        "refresh signing-key: 8 pins stopped verifying",
        "refresh: 8 sources regressed",
    ]


def test_gate_signing_below_the_threshold_still_opens_one_issue_each():
    sf = [
        SigningFailure(f"d{i}:v", "rotated", "foreign-signer", actual_signer_fpr="BBB")
        for i in range(3)
    ]
    plan = plan_escalation(_report(total=3, signing_key_failures=sf), [])
    assert sorted(t["title"] for t in plan["to_open"]) == [
        "refresh signing-key: d0:v",
        "refresh signing-key: d1:v",
        "refresh signing-key: d2:v",
    ]
    assert plan["mass_outage"] is False


def _body(*failures: SigningFailure) -> str:
    report = _report(total=len(failures), signing_key_failures=list(failures))
    return plan_escalation(report, [])["to_open"][0]["body"]


def test_gate_unsigned_issue_does_not_send_the_reader_after_a_new_key():
    """Parrot 7.4: nothing signed the file. The rotation copy -- confirm the new signer is the
    project's announced key, then update `signing_key.fingerprint` -- points at a key that does
    not exist."""
    body = _body(SigningFailure("parrot:home", "the file carries no signature", "unsigned"))
    assert "not a key rotation" in body
    assert "rotation is the usual cause" not in body
    assert "update `signing_key.fingerprint`" not in body


def test_gate_bad_signature_issue_is_not_a_rotation():
    """The pin's own signature stopped matching its file: skew or tampering, no new key."""
    body = _body(SigningFailure("debian:netinst", "pin sig mismatch", "bad-signature"))
    assert "not a key rotation" in body
    assert "update `signing_key.fingerprint`" not in body


def test_gate_mass_unsigned_failures_do_not_read_as_a_rotation():
    """Issue #17's body: six unsigned files, headlined "likely a single upstream rotation"."""
    body = _body(*(SigningFailure(f"parrot:e{i}", "no signature", "unsigned") for i in range(6)))
    assert "likely a single upstream rotation" not in body
    assert "not a key rotation" in body
    assert "parrot:e3" in body  # every affected key still named


def test_gate_mass_mixed_causes_judge_the_rotation_on_the_foreign_signers_alone():
    """Four unsigned + three re-signed by one new key: the one-signer verdict is about those three,
    and must not claim that all seven share a signer."""
    sf = [SigningFailure(f"u{i}:v", "no signature", "unsigned") for i in range(4)]
    sf += [
        SigningFailure(f"f{i}:v", "signed by BBB", "foreign-signer", actual_signer_fpr="BBB")
        for i in range(3)
    ]
    body = _body(*sf)
    assert "All 3 are now signed" in body and "All 7" not in body
    assert "u2:v" in body and "f1:v" in body


# --------------------------------------------------------- end-to-end report from a run


def test_report_captures_a_structural_regression_with_the_candidates_a_fix_needs(tmp_path, monkeypatch):
    """A tracked source whose regex stopped matching what upstream lists → the report marks it
    structural + regression and carries the filenames the endpoint serves now."""
    cfg = tmp_path / "sources.yaml"
    cfg.write_text(
        "distros:\n  nobara:\n    strategy: directory_index\n"
        "    discover: {enumerable: false, reason: fixture}\n"
        "    params:\n"
        "      index: \"https://n/\"\n"
        "      match: '^ubuntu-[0-9.]+\\.iso$'\n"        # will not match what the index lists
        "      version_pattern: 'ubuntu-([0-9.]+)'\n"
        "    variants:\n      kde: {label: Nobara KDE}\n"
    )
    # state: nobara:kde WAS resolving (version 40) -> this is a regression, not a new/never-resolved key.
    state_path = tmp_path / "state.json"
    s = State()
    s.update(Release(distro="nobara", variant="kde", version="40", title="t", filename="x.iso", checksum="a"), "a")
    s.save(state_path)

    client = FakeClient({"https://n/": autoindex_html(["Nobara-41-KDE.iso", "Nobara-41-GNOME.iso"])})
    monkeypatch.setattr(run_refresh, "CONFIG", cfg)
    monkeypatch.setattr(run_refresh, "STATE", state_path)
    monkeypatch.setattr(run_refresh, "Client", lambda *a, **k: client)

    report = tmp_path / "report.json"
    run_refresh.main(["--dry-run", "--report", str(report), "--only", "nobara"])

    data = json.loads(report.read_text())
    assert data["total"] == 1 and data["resolved"] == 0
    f = data["failures"][0]
    assert f["key"] == "nobara:kde"
    assert f["failure_class"] == "structural" and f["cause"] == "none-matched"
    assert f["regression"] is True and f["last_good_version"] == "40"
    assert "Nobara-41-KDE.iso" in f["observed_candidates"]  # what upstream lists now, for the fix
    assert "--only nobara:kde" in f["repro"]

    # And the gate would escalate it: structural + regression -> exit 1, one issue.
    plan = plan_escalation(data, open_issues=[])
    assert plan["exit_code"] == 1
    assert [t["title"] for t in plan["to_open"]] == ["refresh failure: nobara:kde"]


def test_a_timed_out_sums_leaves_the_entry_untouched_and_the_gate_green(tmp_path, monkeypatch):
    """The incident, end to end.

    A mirror read-timed out on SHA512SUMS. The entry resolved anyway with `checksum=None`, the
    signing re-fetch of the same file happened to succeed, and the None was reported as a key
    rotation: bogus issue, valid pin stripped, job failed. A transient mirror blip must instead
    leave the entry exactly as it was and say nothing.
    """
    cfg = tmp_path / "sources.yaml"
    cfg.write_text(
        "distros:\n  debian:\n    strategy: directory_index\n"
        "    discover: {enumerable: false, reason: fixture}\n"
        "    params:\n"
        '      index: "https://cdimage/"\n'
        "      match: '^debian-[0-9.]+-amd64-netinst\\.iso$'\n"
        "      version_pattern: 'debian-([0-9.]+)-amd64'\n"
        '      sums: "SHA512SUMS"\n'
        "    variants:\n      netinst: {label: Debian netinst}\n"
    )
    # The entry was resolving yesterday, with a real checksum -- so this is a regression candidate.
    state_path = tmp_path / "state.json"
    s = State()
    s.update(
        Release(
            distro="debian", variant="netinst", version="13.6.0", title="t",
            filename="debian-13.6.0-amd64-netinst.iso", checksum="b" * 128,
        ),  # fmt: skip
        "b" * 128,
    )
    s.save(state_path)

    client = FakeClient(
        {"https://cdimage/": autoindex_html(["debian-13.6.0-amd64-netinst.iso"])},
        fail={"https://cdimage/SHA512SUMS": "ReadTimeout"},
    )
    monkeypatch.setattr(run_refresh, "CONFIG", cfg)
    monkeypatch.setattr(run_refresh, "STATE", state_path)
    monkeypatch.setattr(run_refresh, "Client", lambda *a, **k: client)

    report = tmp_path / "report.json"
    run_refresh.main(["--dry-run", "--report", str(report), "--only", "debian"])

    data = json.loads(report.read_text())
    assert len(data["failures"]) == 1
    f = data["failures"][0]
    assert f["key"] == "debian:netinst"
    assert f["failure_class"] == "transient", "a mirror timeout is not a content regression"
    assert data["signing_key_failures"] == [], "and above all, not a key rotation"

    # The gate stays green and silent: nothing to fix, retry tomorrow.
    plan = plan_escalation(data, open_issues=[])
    assert plan == {"exit_code": 0, "to_open": [], "to_close": [], "mass_outage": False}

    # The entry keeps yesterday's good checksum rather than shipping `checksum: null`.
    kept = State.load(state_path).records["debian:netinst"]
    assert kept.release.checksum == "b" * 128


def test_a_listing_blip_that_heals_by_the_re_listing_opens_no_issue(tmp_path, monkeypatch):
    """The 2026-08-28 incident, end to end.

    `mirrors.edge.kernel.org` lost three tries to a handshake timeout and `Network is unreachable`,
    so `autoindex` returned `[]` and the resolver returned None. Three seconds later `diagnose`'s
    own re-listing served all 8 files -- and *that* fetch is what got classified, so a mirror blip
    opened `refresh failure: debian:netinst` and failed the nightly job. The failing fetch is the
    one that decides.
    """
    cfg = tmp_path / "sources.yaml"
    cfg.write_text(
        "distros:\n  debian:\n    strategy: directory_index\n"
        "    discover: {enumerable: false, reason: fixture}\n"
        "    params:\n"
        '      index: "https://mirror/iso-cd/"\n'
        "      match: '^debian-[0-9.]+-amd64-netinst\\.iso$'\n"
        "      version_pattern: 'debian-([0-9.]+)-amd64'\n"
        "    variants:\n      netinst: {label: Debian netinst}\n"
    )
    iso = "debian-13.6.0-amd64-netinst.iso"
    # It was resolving yesterday, so a structural verdict here WOULD escalate.
    state_path = tmp_path / "state.json"
    s = State()
    s.update(
        Release(distro="debian", variant="netinst", version="13.6.0", title="t", filename=iso, checksum="b"),
        "b",
    )  # fmt: skip
    s.save(state_path)

    class BlipThenFine(FakeClient):
        """Fails the index once, then serves it -- resolve loses the wire, diagnose does not."""

        def get(self, url, headers=None, probe=False):
            r = super().get(url, headers)
            self.fail.pop(url, None)  # the blip cleared before the next fetch
            return r

    client = BlipThenFine(
        {"https://mirror/iso-cd/": autoindex_html([iso])},
        fail={"https://mirror/iso-cd/": "ConnectTimeout"},
    )
    monkeypatch.setattr(run_refresh, "CONFIG", cfg)
    monkeypatch.setattr(run_refresh, "STATE", state_path)
    monkeypatch.setattr(run_refresh, "Client", lambda *a, **k: client)

    report = tmp_path / "report.json"
    run_refresh.main(["--dry-run", "--report", str(report), "--only", "debian"])

    data = json.loads(report.read_text())
    assert len(data["failures"]) == 1
    f = data["failures"][0]
    assert f["key"] == "debian:netinst"
    assert f["failure_class"] == "transient", "a mirror blip is not a content regression"
    assert f["cause"] == "attempt-transient"
    assert f["regression"] is True  # it WAS resolving -- classification is the only thing gating
    assert iso in f["observed_candidates"], "the re-listing's evidence is still carried"

    # The gate stays green and silent: nothing to fix, retry tomorrow.
    plan = plan_escalation(data, open_issues=[])
    assert plan == {"exit_code": 0, "to_open": [], "to_close": [], "mass_outage": False}


def test_a_transient_torrent_sums_failure_does_not_take_the_whole_run_down(tmp_path, monkeypatch):
    """`attach_torrent` is called outside the resolver try/except, so a `SumsUnavailable` escaping
    it would abort every remaining variant. The ISO resolves; only the torrent is dropped."""
    cfg = tmp_path / "sources.yaml"
    cfg.write_text(
        "distros:\n  debian:\n    strategy: directory_index\n"
        "    discover: {enumerable: false, reason: fixture}\n"
        "    params:\n"
        '      index: "https://cdimage/iso-cd/"\n'
        "      match: '^debian-[0-9.]+-amd64-netinst\\.iso$'\n"
        "      version_pattern: 'debian-([0-9.]+)-amd64'\n"
        '      sums: "SHA512SUMS"\n'
        '      torrent: "../bt-cd/{filename}.torrent"\n'
        '      torrent_sums: "../bt-cd/SHA512SUMS"\n'
        "    variants:\n      netinst: {label: Debian netinst}\n"
    )
    iso = "debian-13.6.0-amd64-netinst.iso"
    client = FakeClient(
        {
            "https://cdimage/iso-cd/": autoindex_html([iso]),
            "https://cdimage/iso-cd/SHA512SUMS": f"{'b' * 128}  {iso}\n",
            "https://cdimage/bt-cd/" + iso + ".torrent": benc(
                {"info": {"name": iso, "length": 9, "piece length": 1, "pieces": b"\0" * 20}}
            ),
        },
        fail={"https://cdimage/bt-cd/SHA512SUMS": "ReadTimeout"},  # the torrent sidecar blips
    )
    monkeypatch.setattr(run_refresh, "CONFIG", cfg)
    monkeypatch.setattr(run_refresh, "STATE", tmp_path / "state.json")
    monkeypatch.setattr(run_refresh, "Client", lambda *a, **k: client)

    report = tmp_path / "report.json"
    assert run_refresh.main(["--dry-run", "--report", str(report), "--only", "debian"]) == 0

    data = json.loads(report.read_text())
    assert data["resolved"] == 1 and data["failures"] == []  # the run survived; ISO still resolved


# ------------------------------------------------- a configured file that does not arrive
#
# Anything the config names must arrive, or the run fails. These run `main()` for real, without
# --dry-run, because what happens to the entry is half of what is under test.

SIDE_IDX = "https://m.example/"
SIDE_ISO = "thing-2.0-amd64.iso"
SIDE_SHA = "c" * 64
SIDE_TORRENT = benc(
    {"info": {"name": SIDE_ISO, "length": 9, "piece length": 1, "pieces": b"\0" * 20}}
)


def _sidecar_run(
    tmp_path, monkeypatch, *, params, pages=None, listed=(), fail=None, record=None, **extra
):
    """One variant, its record from yesterday, one real run. Returns report, plan, today's record."""
    cfg = tmp_path / "sources.yaml"
    cfg.write_text(
        "distros:\n  thing:\n    strategy: directory_index\n"
        "    discover: {enumerable: false, reason: fixture}\n"
        "    params:\n"
        f'      index: "{SIDE_IDX}"\n'
        "      match: '^thing-[0-9.]+-amd64\\.iso$'\n"
        "      version_pattern: 'thing-([0-9.]+)-amd64'\n"
        + "".join(f"      {line}\n" for line in params)
        + "    variants:\n      iso: {label: Thing}\n"
    )
    state_path = tmp_path / "state.json"
    s = State()
    version, checksum = record or ("1.0", "b" * 64)
    s.update(
        Release(
            distro="thing", variant="iso", version=version, title="t",
            filename=f"thing-{version}-amd64.iso", checksum=checksum, **extra,
        ),  # fmt: skip
        checksum,
    )
    s.save(state_path)
    client = FakeClient(
        {SIDE_IDX: autoindex_html([SIDE_ISO, *listed]), **(pages or {})}, fail=fail or {}
    )
    monkeypatch.setattr(run_refresh, "CONFIG", cfg)
    monkeypatch.setattr(run_refresh, "STATE", state_path)
    monkeypatch.setattr(run_refresh, "FEED_DIR", tmp_path / "feed")
    monkeypatch.setattr(run_refresh, "CATALOG", tmp_path / "catalog.md")
    monkeypatch.setattr(run_refresh, "Client", lambda *a, **k: client)
    report = tmp_path / "report.json"
    run_refresh.main(["--report", str(report)])
    data = json.loads(report.read_text())
    return data, plan_escalation(data, []), State.load(state_path).records["thing:iso"]


SUMS = ['sums: "{filename}.sha256"']
GOOD_SUMS = {f"{SIDE_IDX}{SIDE_ISO}.sha256": f"{SIDE_SHA}  {SIDE_ISO}"}


def test_a_new_release_without_its_checksum_publishes_and_fails(tmp_path, monkeypatch):
    """Your feed gets the new ISO, and you get told. EndeavourOS sat like this for 69 days."""
    data, plan, rec = _sidecar_run(tmp_path, monkeypatch, params=SUMS)
    assert rec.version == "2.0" and rec.release.checksum is None
    [f] = data["failures"]
    assert f["cause"] == escalate.CAUSE_SIDECAR_MISSING
    assert f["failure_class"] == "structural" and f["regression"] is True
    assert f["endpoint"] == f"{SIDE_IDX}{SIDE_ISO}.sha256" and f["status"] == 404
    assert plan["exit_code"] == 1
    assert [i["title"] for i in plan["to_open"]] == ["refresh failure: thing:iso"]


def test_a_sidecar_that_omits_the_artifact_is_an_error_too(tmp_path, monkeypatch):
    pages = {f"{SIDE_IDX}{SIDE_ISO}.sha256": f"{SIDE_SHA}  other.iso"}
    data, plan, _ = _sidecar_run(tmp_path, monkeypatch, params=SUMS, pages=pages)
    assert plan["exit_code"] == 1
    [f] = data["failures"]
    assert f["cause"] == escalate.CAUSE_SIDECAR_MISSING
    assert f["endpoint"] == f"{SIDE_IDX}{SIDE_ISO}.sha256" and f["status"] == 200
    assert "does not list" in f["reason"]


def test_a_blip_elsewhere_does_not_hide_a_missing_checksum(tmp_path, monkeypatch):
    """A timeout on some other file says nothing about this one. Reading it as "transient" would
    close the open issue, and the next run would reopen it."""
    params = [*SUMS, 'torrent: "{filename}.torrent"']
    fail = {f"{SIDE_IDX}{SIDE_ISO}.torrent": "ReadTimeout"}
    data, plan, _ = _sidecar_run(tmp_path, monkeypatch, params=params, fail=fail)
    assert data["failures"][0]["failure_class"] == "structural"
    assert plan["exit_code"] == 1


def test_the_same_release_keeps_its_checksum(tmp_path, monkeypatch):
    """Clonezilla's CDN bounced four times. Replacing the record would strip a good checksum and
    re-notify subscribers about a release they already have."""
    data, plan, rec = _sidecar_run(tmp_path, monkeypatch, params=SUMS, record=("2.0", "b" * 64))
    assert rec.release.checksum == "b" * 64
    assert rec.hash == "b" * 64  # nothing moved, so nobody is re-notified
    assert plan["exit_code"] == 1  # and it is still an error
    assert data["failures"][0]["cause"] == escalate.CAUSE_SIDECAR_MISSING


def test_a_missing_torrent_publishes_the_iso_and_fails(tmp_path, monkeypatch):
    """The Qubes bug. The direct download is verified, so a bad torrent must not hold it back."""
    params = [*SUMS, 'torrent: "{filename}.torrent"']
    data, plan, rec = _sidecar_run(tmp_path, monkeypatch, params=params, pages=GOOD_SUMS)
    assert rec.version == "2.0" and rec.release.checksum == SIDE_SHA
    assert rec.release.torrent_url is None
    assert plan["exit_code"] == 1
    assert data["failures"][0]["endpoint"] == f"{SIDE_IDX}{SIDE_ISO}.torrent"


def test_a_tampered_torrent_issue_does_not_suggest_a_rename(tmp_path, monkeypatch):
    """A signed checksum that disagrees with the bytes is not a filename problem, and "remove the
    param" is the worst possible advice for it."""
    params = [*SUMS, 'torrent: "{filename}.torrent"', 'torrent_sums: "TORRENTSUMS"']
    pages = {
        **GOOD_SUMS,
        f"{SIDE_IDX}{SIDE_ISO}.torrent": SIDE_TORRENT,
        f"{SIDE_IDX}TORRENTSUMS": f"{'d' * 64}  {SIDE_ISO}.torrent",
    }
    data, plan, rec = _sidecar_run(tmp_path, monkeypatch, params=params, pages=pages)
    assert rec.version == "2.0" and rec.release.torrent_url is None
    assert data["failures"][0]["cause"] == escalate.CAUSE_SIDECAR_TAMPERED
    body = plan["to_open"][0]["body"]
    assert "signed checksum" in body
    assert "renamed" not in body and "remove the param" not in body


def test_a_torrent_no_longer_configured_leaves_the_record(tmp_path, monkeypatch):
    """Following the issue's "remove the param" must actually remove it."""
    _, _, rec = _sidecar_run(
        tmp_path, monkeypatch, params=SUMS, pages=GOOD_SUMS, record=("2.0", SIDE_SHA),
        torrent_url="https://dead.example/x.torrent", info_hash="d" * 40,
    )  # fmt: skip
    assert rec.release.torrent_url is None and rec.release.info_hash is None


def test_a_torrent_miss_on_the_same_release_keeps_the_torrent_and_its_checksum(tmp_path, monkeypatch):
    """Debian's `bt-cd/SHA512SUMS` 404ing must not strip `torrent_checksum` from 14 records."""
    params = [*SUMS, 'torrent: "{filename}.torrent"', 'torrent_sums: "TORRENTSUMS"']
    pages = {**GOOD_SUMS, f"{SIDE_IDX}{SIDE_ISO}.torrent": SIDE_TORRENT}
    data, plan, rec = _sidecar_run(
        tmp_path, monkeypatch, params=params, pages=pages, record=("2.0", SIDE_SHA),
        torrent_url=f"{SIDE_IDX}{SIDE_ISO}.torrent", info_hash="d" * 40,
        torrent_checksum="e" * 64, torrent_checksum_algo="sha256",
    )  # fmt: skip
    assert rec.release.torrent_checksum == "e" * 64
    assert plan["exit_code"] == 1


def test_a_lagging_torrent_stays_quiet(tmp_path, monkeypatch):
    """Tumbleweed's `-Current` torrent names the previous snapshot for a while. It exists, it is
    just behind, so that is not a wrong name and not an error."""
    stale = benc({"info": {"name": "thing-1.0-amd64.iso", "length": 9, "piece length": 1, "pieces": b"\0" * 20}})
    params = [*SUMS, 'torrent: "{filename}.torrent"']
    pages = {**GOOD_SUMS, f"{SIDE_IDX}{SIDE_ISO}.torrent": stale}
    data, plan, rec = _sidecar_run(tmp_path, monkeypatch, params=params, pages=pages)
    assert rec.version == "2.0" and data["failures"] == [] and plan["exit_code"] == 0


def test_a_timed_out_torrent_stays_quiet(tmp_path, monkeypatch):
    params = [*SUMS, 'torrent: "{filename}.torrent"']
    fail = {f"{SIDE_IDX}{SIDE_ISO}.torrent": "ReadTimeout"}
    data, plan, _ = _sidecar_run(tmp_path, monkeypatch, params=params, pages=GOOD_SUMS, fail=fail)
    assert plan["exit_code"] == 0 and plan["to_open"] == []


LINK = 'download_url: "https://dl.example/{filename}"'
LINK_URL = f"https://dl.example/{SIDE_ISO}"


def test_a_download_url_is_what_the_feed_links(tmp_path, monkeypatch):
    """Clonezilla: listed and verified on one host, downloaded from another."""
    data, _, rec = _sidecar_run(
        tmp_path, monkeypatch, params=[*SUMS, LINK], pages={**GOOD_SUMS, LINK_URL: ""}
    )
    assert rec.version == "2.0" and rec.release.download_url == LINK_URL
    assert rec.release.checksum == SIDE_SHA  # still read beside the listing
    assert data["failures"] == []


def test_a_dead_download_url_keeps_the_entry_and_names_the_link(tmp_path, monkeypatch):
    """The listing shows nothing about another host. A release nobody can download is not published:
    the old entry still works, and the issue names the link rather than the listing."""
    data, plan, rec = _sidecar_run(
        tmp_path, monkeypatch, params=[*SUMS, LINK], pages=GOOD_SUMS
    )
    assert rec.version == "1.0"
    [f] = data["failures"]
    assert f["failure_class"] == "structural"
    assert (f["endpoint"], f["status"]) == (LINK_URL, 404)
    assert [i["title"] for i in plan["to_open"]] == ["refresh failure: thing:iso"]


def test_a_download_url_that_timed_out_stays_quiet(tmp_path, monkeypatch):
    data, plan, rec = _sidecar_run(
        tmp_path, monkeypatch, params=[*SUMS, LINK], pages=GOOD_SUMS, fail={LINK_URL: "ReadTimeout"}
    )
    assert rec.version == "1.0"
    assert data["failures"][0]["failure_class"] == "transient"
    assert plan["exit_code"] == 0 and plan["to_open"] == []


def test_a_missing_checksum_is_still_the_file_named_beside_a_download_url(tmp_path, monkeypatch):
    """`_missing_proof` reads the resolve's last fetch as the checksum file. Checking the link after
    it would report a working link as the file that did not arrive."""
    data, _, _ = _sidecar_run(
        tmp_path, monkeypatch, params=[*SUMS, LINK], pages={LINK_URL: ""}
    )
    [f] = data["failures"]
    assert f["cause"] == escalate.CAUSE_SIDECAR_MISSING
    assert (f["endpoint"], f["status"]) == (f"{SIDE_IDX}{SIDE_ISO}.sha256", 404)


@pytest.mark.parametrize("param", ["torrent", "sig"])
def test_a_timed_out_file_leaves_its_issue_open(tmp_path, monkeypatch, param):
    """Quiet is not resolved. The file its issue is about was never seen this run, so closing on it
    would file the same issue again tomorrow."""
    data, _, _ = _sidecar_run(
        tmp_path, monkeypatch, pages=GOOD_SUMS,
        params=[*SUMS, f'{param}: "{{filename}}.{param}"'],
        fail={f"{SIDE_IDX}{SIDE_ISO}.{param}": "ReadTimeout"},
    )  # fmt: skip
    plan = plan_escalation(data, [_open(9, "refresh failure: thing:iso", "refresh-failure")])
    assert plan == {"exit_code": 0, "to_open": [], "to_close": [], "mass_outage": False}


def test_a_file_that_arrives_on_a_retry_was_checked():
    """The trace keeps every attempt, so one that lands second must not hold an issue open."""
    assert not run_refresh._timed_out([("https://x/a", "ReadTimeout"), ("https://x/a", 200)])
    assert not run_refresh._timed_out([("https://x/a", 404)])
    assert run_refresh._timed_out([("https://x/a", 200), ("https://x/b", 503)])


def test_an_unpinned_signature_that_404s_fails(tmp_path, monkeypatch):
    """MX: `sig` with no pin, so nothing ever fetched the URL the feed publishes."""
    params = [*SUMS, 'sig: "{filename}.sig"']
    data, plan, rec = _sidecar_run(tmp_path, monkeypatch, params=params, pages=GOOD_SUMS)
    assert rec.version == "2.0"
    assert plan["exit_code"] == 1
    assert data["failures"][0]["endpoint"] == f"{SIDE_IDX}{SIDE_ISO}.sig"


def test_a_good_unpinned_signature_is_fine(tmp_path, monkeypatch):
    params = [*SUMS, 'sig: "{filename}.sig"']
    pages = {**GOOD_SUMS, f"{SIDE_IDX}{SIDE_ISO}.sig": "signature"}
    data, plan, _ = _sidecar_run(tmp_path, monkeypatch, params=params, pages=pages)
    assert data["failures"] == [] and plan["exit_code"] == 0


def test_a_pinned_checksum_file_opens_one_issue_not_two(tmp_path, monkeypatch):
    """The signing gate already rejects a missing signed file, so the rule must not add a second."""
    params = [
        'sums: "SHA256SUMS"',
        'sig: "SHA256SUMS.asc"',
        f"signing_key: {{url: 'https://k.example/', fingerprint: {PIN}, covers: checksums}}",
    ]
    monkeypatch.setattr(
        run_refresh,
        "verify_signing_key",
        lambda _c, release, _p: SigningOutcome(release, REJECTED, "gone", cause="checksum-absent"),
    )
    data, plan, _ = _sidecar_run(tmp_path, monkeypatch, params=params)
    assert data["failures"] == []
    assert [i["title"] for i in plan["to_open"]] == ["refresh signing-key: thing:iso"]


def test_a_variant_that_promises_nothing_raises_nothing(tmp_path, monkeypatch):
    """Tails ships no checksum, and its config says so by leaving `sums` out."""
    data, plan, rec = _sidecar_run(tmp_path, monkeypatch, params=[])
    assert rec.version == "2.0" and data["failures"] == [] and plan["exit_code"] == 0


def test_a_sidecar_issue_says_what_to_do_and_shows_what_is_listed(tmp_path, monkeypatch):
    """EndeavourOS's `.sha512sum` sat beside the ISO for 69 days. It should be the first thing read."""
    params = ['sums: "{filename}.sha512"']
    listed = [f"{SIDE_ISO}.sha512sum", f"{SIDE_ISO}.sig", "unrelated.iso"]
    _, plan, _ = _sidecar_run(tmp_path, monkeypatch, params=params, listed=listed)
    body = plan["to_open"][0]["body"]
    assert f"{SIDE_IDX}{SIDE_ISO}.sha512" in body and "`404`" in body
    assert f"{SIDE_ISO}.sha512sum" in body
    assert "unrelated.iso" not in body
    assert "renamed" in body and "has not published" in body and "as Tails does" in body
    assert "stopped resolving" not in body


def _fixed_url_run(tmp_path, monkeypatch, pages, *, params=""):
    """A `stable_symlink` variant with yesterday's record, the Aurora and Tumbleweed shape."""
    cfg = tmp_path / "sources.yaml"
    cfg.write_text(
        "distros:\n  thing:\n    strategy: stable_symlink\n"
        "    discover: {enumerable: false, reason: fixture}\n"
        "    params:\n"
        f"{params}"
        '      url: "https://m.example/iso/thing-old.iso"\n'
        '      sums: "{filename}-CHECKSUM"\n'
        "      token: {from: sidecar_filename, pattern: '(Snapshot\\d{8})'}\n"
        "    variants:\n      iso: {label: Thing}\n"
    )
    state_path = tmp_path / "state.json"
    s = State()
    s.update(
        Release(
            distro="thing", variant="iso", version="Snapshot20261103", title="t",
            filename="thing-old.iso", checksum="b" * 64,
        ),  # fmt: skip
        "b" * 64,
    )
    s.save(state_path)
    monkeypatch.setattr(run_refresh, "CONFIG", cfg)
    monkeypatch.setattr(run_refresh, "STATE", state_path)
    monkeypatch.setattr(run_refresh, "FEED_DIR", tmp_path / "feed")
    monkeypatch.setattr(run_refresh, "CATALOG", tmp_path / "catalog.md")
    monkeypatch.setattr(run_refresh, "Client", lambda *a, **k: FakeClient(pages))
    report = tmp_path / "report.json"
    run_refresh.main(["--report", str(report)])
    return json.loads(report.read_text())


def test_a_fixed_url_that_vanished_names_the_file_that_404d(tmp_path, monkeypatch):
    """#30 said "resolver returned None" at the Leap directory, status None, for a Tumbleweed
    sidecar that had 404d. The issue should send you to the file."""
    data = _fixed_url_run(
        tmp_path, monkeypatch, {},
        params='      version_dir: "https://m.example/leap/"\n',
    )  # fmt: skip
    [f] = data["failures"]
    assert f["endpoint"] == "https://m.example/iso/thing-old.iso-CHECKSUM"
    assert f["status"] == 404


def test_a_renamed_artifact_shows_what_replaced_it():
    """Aurora's issue said "nothing, or no listing" while its host listed the new names, because
    nothing shares the old stem. A rename is exactly when that list matters most."""
    client = FakeClient(
        {
            "https://m.example/iso/": autoindex_html(
                ["thing-new.iso", "thing-new.iso-CHECKSUM", "README.txt"]
            )
        }
    )
    variant = Variant("thing", "iso", "stable_symlink", {"url": "https://m.example/iso/thing-old.iso"})
    release = Release(
        distro="thing", variant="iso", version="1", title="t", filename="thing-old.iso",
        download_url="https://m.example/iso/thing-old.iso",
    )  # fmt: skip
    strategy = run_refresh.REGISTRY["stable_symlink"]()
    assert run_refresh._beside(strategy, variant, variant.params, client, release) == [
        "thing-new.iso",
        "thing-new.iso-CHECKSUM",
    ]


# ------------------------------------------- never replace a gpg-verified record with less
#
# The signing gate's verdict is stubbed (gpg is covered in test_signing_key); what is under test is
# the runner's rule. These run WITHOUT --dry-run: a dry run never saves state, so a hold could not
# be observed there.

PIN = "A" * 40
IDX = "https://iso.example/7.4/"
ISO_74 = "Parrot-home-7.4_amd64.iso"


def _parrot_cfg(tmp_path):
    cfg = tmp_path / "sources.yaml"
    cfg.write_text(
        "distros:\n  parrot:\n    strategy: directory_index\n"
        "    discover: {enumerable: false, reason: fixture}\n"
        "    params:\n"
        f'      index: "{IDX}"\n'
        "      match: '^Parrot-home-[0-9.]+_amd64\\.iso$'\n"
        "      version_pattern: '-([0-9.]+)_amd64'\n"
        '      sums: "signed-hashes.txt"\n'
        '      sig: "signed-hashes.txt"\n'
        "      signing_key:\n"
        '        url: "https://keys.example/k"\n'
        f"        fingerprint: {PIN}\n"
        "        covers: clearsigned\n"
        "    variants:\n      home: {label: Parrot Home}\n"
    )
    return cfg


def _verified_73(state_path, *, pin=PIN, url="https://iso.example/7.3/Parrot-home-7.3_amd64.iso"):
    """Yesterday's record: 7.3, sha512, pinned -- what a VERIFIED run left behind."""
    s = State()
    s.update(
        Release(
            distro="parrot", variant="home", version="7.3", title="t",
            filename=url.rsplit("/", 1)[-1], download_url=url,
            checksum="c" * 128, checksum_algo="sha512",
            signature_url=url.rsplit("/", 1)[0] + "/signed-hashes.txt",
            signing_key_url="https://keys.example/k", signing_key_fingerprint=pin,
            signature_target="checksums",
        ),  # fmt: skip
        "c" * 128,
    )
    s.save(state_path)


def _run(tmp_path, monkeypatch, client, verdict, *, argv=(), cause="unsigned", status=None):
    """Drive `main` over the parrot fixture with the signing verdict forced to `verdict`. `status`
    is the fetch answer a REJECTED rests on (None: gpg judged bytes that arrived)."""

    def gate(_client, release, _params):
        if verdict == REJECTED:
            dropped = replace(
                release, signature_url=None, signing_key_url=None,
                signing_key_fingerprint=None, signature_target=None,
            )  # fmt: skip
            return SigningOutcome(
                dropped, REJECTED, "no OpenPGP signature", cause=cause, status=status
            )
        return SigningOutcome(replace(release, signature_target="checksums"), DEFERRED, "blip")

    monkeypatch.setattr(run_refresh, "CONFIG", _parrot_cfg(tmp_path))
    monkeypatch.setattr(run_refresh, "STATE", tmp_path / "state.json")
    monkeypatch.setattr(run_refresh, "FEED_DIR", tmp_path / "feed")
    monkeypatch.setattr(run_refresh, "CATALOG", tmp_path / "catalog.md")
    monkeypatch.setattr(run_refresh, "Client", lambda *a, **k: client)
    monkeypatch.setattr(run_refresh, "verify_signing_key", gate)
    report = tmp_path / "report.json"
    run_refresh.main(["--report", str(report), "--only", "parrot", *argv])
    return json.loads(report.read_text()), State.load(tmp_path / "state.json")


def _staged_74():
    """Parrot's staging dir: a 7.4 ISO and an md5-only hashes file."""
    return FakeClient(
        {
            IDX: autoindex_html([ISO_74, "signed-hashes.txt"]),
            IDX + "signed-hashes.txt": f"Parrot OS 7.4\n\nmd5\n{'6' * 32}  {ISO_74}\n",
        }
    )


def test_a_pinned_release_its_signed_file_omits_is_held_and_fails(tmp_path, monkeypatch):
    """The signed file is fine and just does not list the ISO. There is nothing to check, so the
    gate defers, and a verified entry holds. A timeout raises before this, so waiting is wrong:
    nothing here will fix itself, and the release used to sit held with the job passing."""
    _verified_73(tmp_path / "state.json")
    client = FakeClient(
        {
            IDX: autoindex_html([ISO_74, "signed-hashes.txt"]),
            IDX + "signed-hashes.txt": f"Parrot OS 7.4\n\nsha512\n{'6' * 128}  another.iso\n",
        }
    )
    data, state = _run(tmp_path, monkeypatch, client, DEFERRED)
    assert state.records["parrot:home"].version == "7.3"  # a verified entry still holds
    [f] = data["failures"]
    assert f["cause"] == escalate.CAUSE_SIDECAR_MISSING and f["failure_class"] == "structural"
    assert plan_escalation(data, [])["exit_code"] == 1


def test_a_rejected_new_release_is_held_at_the_verified_one(tmp_path, monkeypatch):
    """Parrot 7.4: unsigned, md5-only. The feed must keep 7.3 (sha512 + pin) and say so in the
    issue, rather than publish 7.4 as md5 with the claim dropped."""
    _verified_73(tmp_path / "state.json")
    data, state = _run(tmp_path, monkeypatch, _staged_74(), REJECTED)
    kept = state.records["parrot:home"]
    assert (kept.version, kept.release.checksum_algo) == ("7.3", "sha512")
    assert kept.release.signing_key_fingerprint == PIN
    [sf] = data["signing_key_failures"]
    assert sf["cause"] == "unsigned" and sf["held_version"] == "7.3"


def test_a_rejected_same_release_keeps_its_pin(tmp_path, monkeypatch):
    """Same artifact, but its signature now fails: the issue opens, and the record keeps the pin
    it earned -- `enrich` must not rewrite it with the claim stripped."""
    _verified_73(tmp_path / "state.json", url=IDX + "Parrot-home-7.3_amd64.iso")
    iso = "Parrot-home-7.3_amd64.iso"
    client = FakeClient(
        {IDX: autoindex_html([iso]), IDX + "signed-hashes.txt": f"{'c' * 128}  {iso}\n"}
    )
    data, state = _run(tmp_path, monkeypatch, client, REJECTED)
    assert state.records["parrot:home"].release.signing_key_fingerprint == PIN
    assert data["signing_key_failures"][0]["held_version"] == "7.3"


def test_a_refused_recheck_of_the_carried_release_opens_nothing(tmp_path, monkeypatch):
    """#38, #39, #64: clonezilla.org's CDN answered the runner 403 over the release the feed
    already carried, verified (on 12-08 for both CHECKSUMS.TXT and its signature). Nothing changed,
    so there is nothing to hold or report: no issue, the record untouched, the job passing."""
    iso = "Parrot-home-7.3_amd64.iso"
    _verified_73(tmp_path / "state.json", url=IDX + iso)
    client = FakeClient({IDX: autoindex_html([iso])}, fail={IDX + "signed-hashes.txt": 403})
    data, state = _run(tmp_path, monkeypatch, client, REJECTED, status=403)
    rec = state.records["parrot:home"]
    assert (rec.version, rec.release.checksum) == ("7.3", "c" * 128)
    assert rec.release.signing_key_fingerprint == PIN
    assert data["signing_key_failures"] == [] and data["failures"] == []
    assert plan_escalation(data, [])["exit_code"] == 0


def test_a_refused_new_release_still_escalates(tmp_path, monkeypatch):
    """#42: the day 3.3.5-3 went public, the CDN refused the runner and the new release waited.
    That hold costs the feed something, so it still opens the issue."""
    _verified_73(tmp_path / "state.json")
    data, state = _run(tmp_path, monkeypatch, _staged_74(), REJECTED, status=403)
    assert state.records["parrot:home"].version == "7.3"
    [sf] = data["signing_key_failures"]
    assert sf["held_version"] == "7.3"


def test_a_refused_recheck_whose_checksum_moved_still_escalates(tmp_path, monkeypatch):
    """Same version and URL, but the checksum file now names other bytes: a respin nobody verified.
    A refused signature says nothing about those, so it escalates."""
    iso = "Parrot-home-7.3_amd64.iso"
    _verified_73(tmp_path / "state.json", url=IDX + iso)
    client = FakeClient(
        {IDX: autoindex_html([iso]), IDX + "signed-hashes.txt": f"{'d' * 128}  {iso}\n"}
    )
    data, state = _run(tmp_path, monkeypatch, client, REJECTED, status=403)
    assert state.records["parrot:home"].release.checksum == "c" * 128
    assert data["signing_key_failures"][0]["held_version"] == "7.3"


def test_a_404_on_the_carried_release_still_escalates(tmp_path, monkeypatch):
    """A 404 is not a refusal: deleting the signature is the cheapest way to strip one."""
    iso = "Parrot-home-7.3_amd64.iso"
    _verified_73(tmp_path / "state.json", url=IDX + iso)
    client = FakeClient({IDX: autoindex_html([iso])})  # signed-hashes.txt unmapped -> 404
    data, _ = _run(tmp_path, monkeypatch, client, REJECTED, status=404)
    assert data["signing_key_failures"][0]["held_version"] == "7.3"


def test_a_deferred_check_of_the_same_release_keeps_its_pin(tmp_path, monkeypatch):
    """2026-09-21: a keyserver blip made 118 variants DEFERRED, and `enrich` rewrote each record
    without its pin (142 pinned -> 24; back to 142 the next day). A hiccup must never strip a pin."""
    _verified_73(tmp_path / "state.json", url=IDX + "Parrot-home-7.3_amd64.iso")
    iso = "Parrot-home-7.3_amd64.iso"
    client = FakeClient(
        {IDX: autoindex_html([iso]), IDX + "signed-hashes.txt": f"{'c' * 128}  {iso}\n"}
    )
    data, state = _run(tmp_path, monkeypatch, client, DEFERRED)
    assert state.records["parrot:home"].release.signing_key_fingerprint == PIN
    assert data["signing_key_failures"] == []  # couldn't-check stays silent


@pytest.mark.parametrize(
    ("verdict", "status", "fail"),
    [
        (DEFERRED, None, {}),  # a keyserver blip
        (REJECTED, 403, {IDX + "signed-hashes.txt": 403}),  # the host refused the runner
    ],
    ids=["deferred", "refused"],
)
@pytest.mark.parametrize("title", ["refresh signing-key: parrot:home", "refresh failure: parrot:home"])
def test_a_signature_nobody_checked_leaves_its_issue_open(
    tmp_path, monkeypatch, verdict, status, fail, title
):
    """Neither is evidence, so neither opens an issue. Neither proves a fix, so neither closes one."""
    iso = "Parrot-home-7.3_amd64.iso"
    _verified_73(tmp_path / "state.json", url=IDX + iso)
    pages = {IDX: autoindex_html([iso]), IDX + "signed-hashes.txt": f"{'c' * 128}  {iso}\n"}
    client = FakeClient(pages, fail=fail)
    data, _ = _run(tmp_path, monkeypatch, client, verdict, status=status)
    label = "refresh-signing-key" if "signing" in title else "refresh-failure"
    plan = plan_escalation(data, [_open(8, title, label)])
    assert plan["exit_code"] == 0 and plan["to_open"] == []
    assert plan["to_close"] == []


def test_a_deferred_new_release_waits_silently(tmp_path, monkeypatch):
    """Couldn't check the new release (a blip): keep the verified one and retry next run -- no
    issue, and nothing unverified published in the meantime."""
    _verified_73(tmp_path / "state.json")
    data, state = _run(tmp_path, monkeypatch, _staged_74(), DEFERRED)
    assert state.records["parrot:home"].version == "7.3"
    assert data["signing_key_failures"] == []


def test_a_deferred_new_release_at_the_same_url_is_published(tmp_path, monkeypatch):
    """A fixed URL whose bytes moved (a stable symlink, a respin): holding would pair the old
    checksum with the new bytes and break every download, so a blip publishes as before."""
    iso = "Parrot-home-7.3_amd64.iso"
    _verified_73(tmp_path / "state.json", url=IDX + iso)
    client = FakeClient(
        {IDX: autoindex_html([iso]), IDX + "signed-hashes.txt": f"{'d' * 128}  {iso}\n"}
    )
    _, state = _run(tmp_path, monkeypatch, client, DEFERRED)
    assert state.records["parrot:home"].release.checksum == "d" * 128


def test_a_bumped_pin_does_not_hold_the_old_record(tmp_path, monkeypatch):
    """The config pin moved (a verified rotation): the record was vouched for by the OLD key, so
    there is nothing verified to protect and the new release flows as before."""
    _verified_73(tmp_path / "state.json", pin="B" * 40)
    data, state = _run(tmp_path, monkeypatch, _staged_74(), REJECTED)
    assert state.records["parrot:home"].version == "7.4"
    assert data["signing_key_failures"][0]["held_version"] is None


def test_with_no_verified_record_a_rejected_release_degrades(tmp_path, monkeypatch):
    data, state = _run(tmp_path, monkeypatch, _staged_74(), REJECTED)
    rec = state.records["parrot:home"]
    assert rec.version == "7.4" and rec.release.signature_url is None
    assert data["signing_key_failures"][0]["held_version"] is None


def test_a_hold_is_listed_in_the_run_summary(tmp_path, monkeypatch):
    """A hold keeps the feed stale on purpose; the run's receipt must say so, not "nothing moved"."""
    _verified_73(tmp_path / "state.json")
    summary = tmp_path / "summary.md"
    _run(tmp_path, monkeypatch, _staged_74(), DEFERRED, argv=("--summary", str(summary)))
    text = summary.read_text()
    assert "Held" in text and "`parrot:home`" in text and "7.4" in text
    assert "Nothing moved upstream" not in text


def test_a_dry_run_prints_the_held_row(tmp_path, monkeypatch, capsys):
    _verified_73(tmp_path / "state.json")
    _run(tmp_path, monkeypatch, _staged_74(), REJECTED, argv=("--dry-run",))
    row = next(ln for ln in capsys.readouterr().out.splitlines() if ln.startswith("parrot:home"))
    assert "7.3" in row and "held" in row


def test_gate_names_the_release_the_feed_kept():
    body = _body(
        SigningFailure("parrot:home", "no signature", "unsigned", held_version="7.3")
    )
    assert "keeps `7.3`" in body


def test_a_rejected_respin_at_the_same_url_is_held(tmp_path, monkeypatch):
    """Same URL, new bytes, and the gate has evidence against them: fail closed. (Only a release
    the gate could not check is published at an unchanged URL.)"""
    iso = "Parrot-home-7.3_amd64.iso"
    _verified_73(tmp_path / "state.json", url=IDX + iso)
    client = FakeClient(
        {IDX: autoindex_html([iso]), IDX + "signed-hashes.txt": f"{'d' * 128}  {iso}\n"}
    )
    data, state = _run(tmp_path, monkeypatch, client, REJECTED)
    assert state.records["parrot:home"].release.checksum == "c" * 128
    assert data["signing_key_failures"][0]["held_version"] == "7.3"


def test_gate_a_refused_signature_url_is_not_read_as_an_unsigned_release():
    """clonezilla.org's CDN answers 403 to the feed's client (and 200 to curl, same UA): the
    signature exists, the host refuses us. The copy must not tell the reader nothing signed it."""
    body = _body(
        SigningFailure(
            "clonezilla:default",
            "no signature at https://clonezilla.org/downloads/stable/data/CHECKSUMS.TXT.gpg"
            " (it answered 403)",
            "unsigned",
        )
    )
    assert "refuses this client" in body


def test_a_held_respin_row_tells_the_two_releases_apart(tmp_path, monkeypatch):
    """A same-version respin that fails verification is held -- and its Held row read
    `| 7.3 | 7.3 |`, two identical cells. The unpublished release must be distinguishable."""
    iso = "Parrot-home-7.3_amd64.iso"
    _verified_73(tmp_path / "state.json", url=IDX + iso)
    client = FakeClient(
        {IDX: autoindex_html([iso]), IDX + "signed-hashes.txt": f"{'d' * 128}  {iso}\n"}
    )
    summary = tmp_path / "summary.md"
    _run(tmp_path, monkeypatch, client, REJECTED, argv=("--summary", str(summary)))
    row = next(ln for ln in summary.read_text().splitlines() if ln.startswith("| `parrot:home`"))
    kept, not_published = (cell.strip() for cell in row.split("|")[2:4])
    assert kept == "7.3" and not_published != kept and "7.3" in not_published
