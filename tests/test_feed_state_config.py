"""Feed rendering, state keying, config validation, and the generated catalog.

The determinism tests are the ones that keep `git diff` meaningful: if any
generated file embeds a clock, the daily commit is never empty and a diff stops
meaning "a distro released something".
"""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from datetime import UTC, datetime

import pytest

from conftest import NOT_ENUMERABLE
from distro_iso_feed import docs, feed
from distro_iso_feed.config import ConfigError, load
from distro_iso_feed.models import Release, Source, Variant, arch_tag
from distro_iso_feed.state import State
from distro_iso_feed.strategies import REGISTRY

ATOM = {"a": "http://www.w3.org/2005/Atom"}
NOW = datetime(2026, 7, 9, 6, 17, tzinfo=UTC)
SHA256 = "1620295f6a00c27c3208f0c00b8ece4eab1ec69b9002152d97488bf26a426ddf"


def make_release(**kw) -> Release:
    base = dict(
        distro="fedora",
        variant="workstation",
        version="44-1.7",
        title="Fedora Workstation 44-1.7 (x86_64)",
        download_url="https://example/Fedora-Workstation-Live-44-1.7.x86_64.iso",
        filename="Fedora-Workstation-Live-44-1.7.x86_64.iso",
        checksum=SHA256,
        checksum_algo="sha256",
    )
    base.update(kw)
    return Release(**base)


def state_with(*releases: Release) -> State:
    s = State()
    for r in releases:
        s.update(r, r.checksum or "h", now=NOW)
    return s


# ------------------------------------------------------------------------- identifiers


def test_guid_state_key_and_atom_id_are_distinct():
    r = make_release()
    assert r.guid() == "fedora:workstation:44-1.7"
    assert r.state_key == "fedora:workstation"  # the guid PREFIX
    assert feed.atom_id(r).startswith("https://github.com/")


def test_atom_id_is_an_absolute_iri_not_the_raw_url():
    r = make_release()
    aid = feed.atom_id(r)
    assert aid.startswith("https://github.com/andyattebery/distro-iso-feed/id/")
    assert "raw.githubusercontent.com" not in aid


def test_respin_changes_guid_even_though_upstream_version_is_identical():
    """Fedora reports version "44" for both; the filename and sha256 differ.

    Keyed on "44", the id would not move and no reader that dedups by id would
    ever see the respin.
    """
    a = make_release(version="44-1.7")
    b = make_release(version="44-1.8", checksum="f" * 64)
    assert a.guid() != b.guid()


# ------------------------------------------------------------------------------ state


def test_new_version_replaces_record_rather_than_adding_a_key():
    s = state_with(make_release(version="44-1.7"))
    s.update(make_release(version="44-1.8"), "other-hash", now=NOW)
    assert list(s.records) == ["fedora:workstation"]
    assert s.records["fedora:workstation"].version == "44-1.8"


def test_unchanged_release_is_not_rewritten():
    r = make_release()
    s = state_with(r)
    assert s.update(r, r.checksum, now=NOW) is False


def test_failed_resolve_leaves_state_byte_identical(tmp_path):
    """A None resolve must never remove an entry: stale, never empty."""
    s = state_with(make_release())
    p = tmp_path / "state.json"
    s.save(p)
    before = p.read_bytes()
    State.load(p).save(p)  # a run in which nothing resolved
    assert p.read_bytes() == before


def test_prune_drops_only_keys_outside_the_config():
    kept, gone = make_release(), make_release(distro="debian", variant="netinst")
    s = state_with(kept, gone)

    assert s.prune({kept.state_key}) == [gone.state_key]
    assert list(s.records) == [kept.state_key]


def test_enrich_never_removes_a_torrent():
    """A miss on the same release must not strip what the record already has. On 2026-07-17 a
    transient failure took the torrent off four `debian:netinst` entries for a day."""
    s = state_with(
        make_release(
            torrent_url="https://x/w.iso.torrent", info_hash="d" * 40, torrent_checksum="e" * 64
        )
    )
    assert s.enrich(make_release(), keep_torrent=True) is False
    unvouched = make_release(torrent_url="https://x/w.iso.torrent", info_hash="d" * 40)
    assert s.enrich(unvouched, keep_torrent=True) is False
    assert s.records["fedora:workstation"].release.torrent_checksum == "e" * 64


def test_enrich_adds_metadata_without_moving_seen_or_version():
    """The migration: a torrent attached to a known ISO must rewrite the record while
    keeping `version`, `hash`, and `seen` -- so no feed timestamp moves and no reader
    re-notifies."""
    s = state_with(make_release())
    before = s.records["fedora:workstation"]
    seen_before, hash_before = before.seen, before.hash

    enriched = make_release(torrent_url="https://x/w.iso.torrent", info_hash="d" * 40)
    assert s.enrich(enriched) is True

    rec = s.records["fedora:workstation"]
    assert rec.seen == seen_before  # the re-notify guard
    assert rec.hash == hash_before
    assert rec.version == before.version
    assert rec.release.torrent_url == "https://x/w.iso.torrent"  # the new data landed


def test_enrich_is_a_noop_when_nothing_changed():
    s = state_with(make_release())
    assert s.enrich(make_release()) is False


def test_enrich_declines_a_version_move():
    """A real move is update()'s job, and carries a fresh `seen`. enrich must not
    quietly swallow it under the old timestamp."""
    s = state_with(make_release(version="44-1.7"))
    assert s.enrich(make_release(version="44-1.8", torrent_url="https://x/t")) is False


def test_enrich_declines_an_unknown_variant():
    assert State().enrich(make_release()) is False


# ------------------------------------------------------------------------------- feed


def test_every_entry_has_an_enclosure_with_type():
    s = state_with(make_release())
    root = ET.fromstring(feed._atom(s.entries(), title="t", self_url="u", feed_id="i"))
    links = root.findall(".//a:entry/a:link", ATOM)
    enclosure = [x for x in links if x.get("rel") == "enclosure"]
    assert len(enclosure) == 1
    assert enclosure[0].get("type") == "application/x-iso9660-image"


def test_img_gz_enclosure_type_is_gzip_not_iso():
    r = make_release(
        distro="batocera",
        variant="x86_64",
        filename="batocera-x86_64-43.1-20260529.img.gz",
        checksum="0c365dc3c17b05a4b276c579168b01da",
        checksum_algo="md5",
    )
    assert r.content_type == "application/gzip"


@pytest.mark.parametrize(
    ("checksum", "algo", "sig", "verify", "must_contain", "must_not_contain"),
    [
        (SHA256, "sha256", None, "checksum", "sha256: ", "Signature:"),
        (SHA256, "sha256", "https://s.sig", "gpg", "Signature:", "WARNING"),
        (None, None, "https://s.sig", "gpg", "Verify: gpg", "sha256:"),
        (None, None, None, "none", "WARNING: no published checksum", "sha256:"),
    ],
)
def test_four_verify_shapes(checksum, algo, sig, verify, must_contain, must_not_contain):
    """Checksum and signature vary independently: Tails signs without a checksum."""
    r = make_release(checksum=checksum, checksum_algo=algo, signature_url=sig)
    assert r.verify == verify
    summary = feed.summary_for(r)
    assert must_contain in summary
    assert must_not_contain not in summary


def test_md5_label_is_not_hardcoded_to_sha256():
    r = make_release(checksum="0c365dc3c17b05a4b276c579168b01da", checksum_algo="md5")
    assert "md5: " in feed.summary_for(r)


def test_render_is_byte_identical_across_runs(tmp_path):
    """No clock anywhere: the same state renders the same bytes forever."""
    s = state_with(
        make_release(), make_release(distro="debian", variant="netinst", version="13.5.0")
    )
    a, b = tmp_path / "a", tmp_path / "b"
    feed.render(s, a)
    feed.render(s, b)
    for name in ("feed.xml", "feed.rss", "latest.json", "README.md"):
        assert (a / name).read_bytes() == (b / name).read_bytes(), name


def test_feed_updated_is_newest_entry_not_now(tmp_path):
    s = state_with(make_release())
    feed.render(s, tmp_path)
    root = ET.parse(tmp_path / "feed.xml").getroot()
    assert root.findtext("a:updated", namespaces=ATOM) == NOW.isoformat()


def test_latest_json_carries_a_schema_version(tmp_path):
    s = state_with(make_release())
    feed.render(s, tmp_path)
    data = json.loads((tmp_path / "latest.json").read_text())
    assert data["schema"] == feed.SCHEMA_VERSION
    assert "fedora:workstation" in data["releases"]


def test_signing_key_fields_flow_to_latest_json_and_summary(tmp_path):
    fpr = "DF9B9C49EAA9298432589D76DA87E80D6294BE9B"
    url = "https://keys.example/key"
    s = state_with(
        make_release(signing_key_url=url, signing_key_fingerprint=fpr, signature_target="checksums")
    )
    feed.render(s, tmp_path)
    entry = json.loads((tmp_path / "latest.json").read_text())["releases"]["fedora:workstation"]
    assert entry["signing_key_url"] == url
    assert entry["signing_key_fingerprint"] == fpr
    assert entry["signature_target"] == "checksums"

    summary = feed.summary_for(make_release(signing_key_url=url, signing_key_fingerprint=fpr))
    assert f"Key-fingerprint: {fpr}" in summary
    assert f"Signing-key: {url}" in summary

    # An entry without a pin carries neither field / line.
    plain = feed.summary_for(make_release())
    assert "Key-fingerprint:" not in plain


# ----------------------------------------------------------------------------- config


def write(tmp_path, body: str):
    p = tmp_path / "sources.yaml"
    p.write_text(body)
    return p


@pytest.mark.parametrize(
    ("strategy", "sums"),
    [
        ("sourceforge", '["a", "b"]'),  # both format `sums` as a string at resolve time
        ("stable_symlink", '["a", "b"]'),
        ("directory_index", "[]"),
        ("directory_index", "[1]"),
    ],
)
def test_sums_list_is_a_load_error_where_it_cannot_work(tmp_path, strategy, sums):
    p = write(
        tmp_path,
        f"distros:\n  d:\n    strategy: {strategy}\n"
        + NOT_ENUMERABLE
        + f"    variants:\n      v: {{params: {{sums: {sums}}}}}\n",
    )
    with pytest.raises(ConfigError, match="sums"):
        load(p, set(REGISTRY))


@pytest.mark.parametrize(
    ("strategy", "link"),
    [
        ("sourceforge", "https://dl.example/{filename}"),  # only directory_index reads it
        ("directory_index", "https://dl.example/thing-1.0.iso"),  # links 1.0 forever
    ],
)
def test_download_url_is_a_load_error_where_it_cannot_work(tmp_path, strategy, link):
    p = write(
        tmp_path,
        f"distros:\n  d:\n    strategy: {strategy}\n"
        + NOT_ENUMERABLE
        + f"    variants:\n      v: {{params: {{download_url: '{link}'}}}}\n",
    )
    with pytest.raises(ConfigError, match="download_url"):
        load(p, set(REGISTRY))


def test_sums_list_is_a_load_error_in_an_arch_override(tmp_path):
    p = write(
        tmp_path,
        "distros:\n  d:\n    strategy: stable_symlink\n"
        + NOT_ENUMERABLE
        + "    variants:\n      v: {arches: {aarch64: {token: arm64, sums: [a, b]}}}\n",
    )
    with pytest.raises(ConfigError, match="sums"):
        load(p, set(REGISTRY))


@pytest.mark.parametrize("covers", ["checksums", "clearsigned"])
def test_sums_list_is_a_load_error_when_the_signature_covers_it(tmp_path, covers):
    """`signing` derives the signed file from `sig`, which names one sidecar. If the second name
    won, it would fetch the first, get a 404 and report a false REJECTED."""
    p = write(
        tmp_path,
        "distros:\n  d:\n    strategy: directory_index\n"
        + NOT_ENUMERABLE
        + "    params:\n      sig: x.asc\n      signing_key: "
        + f"{{url: 'https://k.example/', fingerprint: {'A' * 40}, covers: {covers}}}\n"
        + "    variants:\n      v: {params: {sums: [a, b]}}\n",
    )
    with pytest.raises(ConfigError, match="sums"):
        load(p, set(REGISTRY))


def test_variant_inherits_distro_strategy(tmp_path):
    p = write(
        tmp_path,
        "distros:\n  d:\n    strategy: json_api\n"
        + NOT_ENUMERABLE
        + "    variants:\n      v: {}\n",
    )
    _, sources = load(p, set(REGISTRY))
    assert sources[0].variants[0].strategy == "json_api"


def test_variant_may_override_strategy_opensuse(tmp_path):
    """The one reason §6 gained an override: Leap lists a dir, Tumbleweed is fixed."""
    p = write(
        tmp_path,
        "distros:\n  opensuse:\n    strategy: directory_index\n"
        + NOT_ENUMERABLE
        + "    variants:\n"
        "      leap-dvd: {}\n      tumbleweed-dvd: {strategy: stable_symlink}\n",
    )
    _, sources = load(p, set(REGISTRY))
    by_name = {v.name: v.strategy for v in sources[0].variants}
    assert by_name == {"leap-dvd": "directory_index", "tumbleweed-dvd": "stable_symlink"}


def test_missing_strategy_is_a_load_time_error(tmp_path):
    p = write(tmp_path, "distros:\n  d:\n" + NOT_ENUMERABLE + "    variants:\n      v: {}\n")
    with pytest.raises(ConfigError, match="no strategy"):
        load(p, set(REGISTRY))


def test_unknown_strategy_is_a_load_time_error(tmp_path):
    p = write(
        tmp_path,
        "distros:\n  d:\n    strategy: telepathy\n"
        + NOT_ENUMERABLE
        + "    variants:\n      v: {}\n",
    )
    with pytest.raises(ConfigError, match="unknown strategy"):
        load(p, set(REGISTRY))


# ---------------------------------------------------------------------------- catalog


def test_catalog_is_generated_from_config_and_state(tmp_path):
    p = write(
        tmp_path,
        "distros:\n  fedora:\n    strategy: json_api\n" + NOT_ENUMERABLE + "    variants:\n"
        "      workstation: {}\n      server: {}\n",
    )
    _, sources = load(p, set(REGISTRY))
    s = state_with(make_release())
    out = tmp_path / "catalog.md"
    docs.render(sources, s, out)
    body = out.read_text()
    assert "| fedora | workstation | x86_64 | json_api | checksum | — | 44-1.7 |" in body
    assert "| fedora | server | x86_64 | json_api | — | — | — |" in body  # configured, unresolved


def test_arch_is_implicit_in_keys_for_x86_64_only():
    """The multi-arch keying rule: x86_64 stays implicit so existing ids never move (no
    re-notify); other arches namespace under `:{arch}`. state_key/guid/atom_id/Variant.key
    all share one rule -- docs.py joins Variant.key to state_key, so they must agree."""
    assert arch_tag("x86_64") == "" and arch_tag("aarch64") == ":aarch64"
    x = make_release(distro="debian", variant="netinst", version="13.6.0", arch="x86_64")
    a = make_release(distro="debian", variant="netinst", version="13.6.0", arch="aarch64")
    assert x.state_key == "debian:netinst" and x.guid() == "debian:netinst:13.6.0"
    assert feed.atom_id(x).endswith("/id/debian/netinst/13.6.0")  # unchanged from pre-arch
    assert a.state_key == "debian:netinst:aarch64" and a.guid() == "debian:netinst:aarch64:13.6.0"
    assert feed.atom_id(a).endswith("/id/debian/netinst:aarch64/13.6.0")
    assert Variant("debian", "netinst", "directory_index", {}).key == "debian:netinst"
    assert (
        Variant("debian", "netinst", "directory_index", {}, arch="aarch64").key
        == "debian:netinst:aarch64"
    )


def test_arch_tag_canary_holds_across_every_output_surface(tmp_path):
    """The arch_tag invariant, guarded on ALL rendered surfaces at once -- not just the id
    properties above. A future key-builder that forgets `models.arch_tag` blanks multi-arch rows
    silently; this fails if any of latest.json's key, the atom id, or the catalog join (docs.py
    joins Variant.key to state_key) stops carrying `:aarch64`."""
    a = make_release(distro="debian", variant="netinst", version="13.6.0", arch="aarch64")
    s = state_with(a)

    feed.render(s, tmp_path)
    payload = json.loads((tmp_path / "latest.json").read_text())
    assert "debian:netinst:aarch64" in payload["releases"]  # latest.json key carries the tag
    assert payload["releases"]["debian:netinst:aarch64"]["arch"] == "aarch64"
    assert "/id/debian/netinst:aarch64/13.6.0" in (tmp_path / "feed.xml").read_text()

    # docs.render joins Variant.key -> state.records[state_key]; if the two used different arch
    # rules the row would show `—` (no match) instead of the version.
    variant = Variant("debian", "netinst", "directory_index", {}, arch="aarch64")
    out = tmp_path / "catalog.md"
    docs.render([Source("debian", (variant,))], s, out)
    assert "| debian | netinst | aarch64 | directory_index | checksum | — | 13.6.0 |" in out.read_text()


def test_arches_expands_to_one_variant_per_arch_with_token_substituted(tmp_path):
    """`arches: {canonical: token}` becomes one Variant per arch: the canonical drives the key
    and Release.arch, the token is substituted into `{token}` in index/match."""
    p = write(
        tmp_path,
        "distros:\n  debian:\n    strategy: directory_index\n"
        + NOT_ENUMERABLE
        + "    variants:\n"
        "      netinst:\n"
        "        arches: {x86_64: amd64, aarch64: arm64}\n"
        "        params: {index: \"https://x/current/{token}/iso-cd/\", "
        "match: '^debian-[0-9.]+-{token}-netinst\\.iso$'}\n",
    )
    _, sources = load(p, set(REGISTRY))
    by_key = {v.key: v for v in sources[0].variants}
    assert set(by_key) == {"debian:netinst", "debian:netinst:aarch64"}  # x86_64 implicit

    x = by_key["debian:netinst"]
    assert x.arch == "x86_64" and x.params["arch"] == "x86_64"  # Variant.arch and params agree
    assert "current/amd64/iso-cd/" in x.params["index"] and "amd64-netinst" in x.params["match"]

    a = by_key["debian:netinst:aarch64"]
    assert a.arch == "aarch64" and a.params["arch"] == "aarch64"
    assert "current/arm64/iso-cd/" in a.params["index"] and "arm64-netinst" in a.params["match"]


def test_arches_override_dict_applies_param_overrides_and_still_substitutes_token(tmp_path):
    """An arch whose value is a dict overrides params for that arch only (a different host/tree),
    while `{token}` still substitutes -- this is what Ubuntu/FreeBSD's cross-host aarch64 needs.
    The `token` defaults to the canonical key and is dropped from the merged params."""
    p = write(
        tmp_path,
        "distros:\n  freebsd:\n    strategy: directory_index\n"
        + NOT_ENUMERABLE
        + "    params: {version_dir: \"https://amd/\", sums: \"SUM-{token}\"}\n"
        "    variants:\n"
        "      disc1:\n"
        "        arches:\n"
        "          x86_64: amd64\n"
        "          aarch64: {token: arm64-aarch64, version_dir: \"https://arm/\"}\n"
        "        params: {match: '^FreeBSD-[0-9.]+-RELEASE-{token}-disc1\\.iso$'}\n",
    )
    _, sources = load(p, set(REGISTRY))
    by_key = {v.key: v for v in sources[0].variants}
    assert set(by_key) == {"freebsd:disc1", "freebsd:disc1:aarch64"}  # x86_64 implicit

    x = by_key["freebsd:disc1"]
    assert x.params["version_dir"] == "https://amd/"  # base host, not overridden
    assert x.params["sums"] == "SUM-amd64" and "amd64-disc1" in x.params["match"]

    a = by_key["freebsd:disc1:aarch64"]
    assert a.arch == "aarch64" and a.params["arch"] == "aarch64"
    assert a.params["version_dir"] == "https://arm/"  # override host wins
    assert "token" not in a.params  # `token` is consumed, not leaked into params
    # `{token}` becomes the override token in BOTH the base-param sums and the variant match
    assert a.params["sums"] == "SUM-arm64-aarch64"
    assert "arm64-aarch64-disc1" in a.params["match"]


def test_arches_must_be_a_non_empty_map(tmp_path):
    with pytest.raises(ConfigError, match="arches"):
        load(
            write(
                tmp_path,
                "distros:\n  d:\n    strategy: json_api\n"
                + NOT_ENUMERABLE
                + "    variants:\n      v: {arches: []}\n",
            ),
            set(REGISTRY),
        )


def test_arch_ignore_must_be_a_list_of_non_empty_names(tmp_path):
    with pytest.raises(ConfigError, match="arch_ignore"):
        load(
            write(
                tmp_path,
                "distros:\n  d:\n    strategy: json_api\n"
                "    discover: {enumerable: false, reason: x, arch_ignore: [ppc64le, '']}\n"
                "    variants:\n      v: {}\n",
            ),
            set(REGISTRY),
        )


def test_arch_ignore_is_accepted_alongside_enumerable_false(tmp_path):
    """Ubuntu discovers arches (off its `arches` maps) while variant enumeration is disabled, so
    `arch_ignore` must be legal under `enumerable: false`, not rejected as a contradiction."""
    _, sources = load(
        write(
            tmp_path,
            "distros:\n  d:\n    strategy: json_api\n"
            "    discover: {enumerable: false, reason: x, arch_ignore: [ppc64le, s390x]}\n"
            "    variants:\n      v: {}\n",
        ),
        set(REGISTRY),
    )
    assert sources[0].discover["arch_ignore"] == ["ppc64le", "s390x"]


def test_catalog_has_no_build_timestamp(tmp_path):
    p = write(
        tmp_path,
        "distros:\n  d:\n    strategy: json_api\n"
        + NOT_ENUMERABLE
        + "    variants:\n      v: {}\n",
    )
    _, sources = load(p, set(REGISTRY))
    out_a, out_b = tmp_path / "a.md", tmp_path / "b.md"
    docs.render(sources, State(), out_a)
    docs.render(sources, State(), out_b)
    assert out_a.read_bytes() == out_b.read_bytes()


# ------------------------------------------------------------------------ run summary


def test_diagnose_classifies_and_shows_what_upstream_lists_now():
    """diagnose both classifies (transient network failure vs structural wrong-content -- the
    escalation gate) and carries the candidates upstream lists NOW, so a fix can see the rename."""
    from conftest import FakeClient, autoindex_html
    from distro_iso_feed.models import Variant
    from distro_iso_feed.run_refresh import diagnose

    s = REGISTRY["directory_index"]()
    v = Variant(distro="x", name="y", strategy="directory_index", params={})
    idx = "https://live.example/"

    # A network failure at the endpoint -> TRANSIENT (retries next run, no issue).
    dead = diagnose(s, v, {"index": idx, "match": r"\.iso$"}, FakeClient(fail={idx: "ConnectTimeout"}))
    assert dead.failure_class == "transient" and "unreachable" in dead.reason

    # A 404 is the server saying "gone" -> STRUCTURAL (moved/removed), never transient.
    moved = diagnose(s, v, {"index": idx, "match": r"\.iso$"}, FakeClient({}))
    assert moved.failure_class == "structural"

    # Reachable (200) but the regex matches nothing -> structural, with the real candidates carried.
    listing = FakeClient({idx: autoindex_html(["debian-13.5.0-amd64-netinst.iso"])})
    bad_match = diagnose(s, v, {"index": idx, "match": r"^ubuntu-.*\.iso$"}, listing)
    assert bad_match.failure_class == "structural" and "none matched" in bad_match.reason
    assert "debian-13.5.0-amd64-netinst.iso" in bad_match.observed_candidates  # what a fix needs

    listing = FakeClient({idx: autoindex_html(["debian-13.5.0-amd64-netinst.iso"])})
    bad_token = diagnose(
        s, v, {"index": idx, "match": r"\.iso$", "version_pattern": r"ubuntu-(\d+)"}, listing
    )
    assert bad_token.failure_class == "structural" and "extracted no token" in bad_token.reason


def test_reachable_empty_names_the_page_it_was_served():
    """On 2026-10-14 and -15 every `ubuntu:*:aarch64` variant failed `reachable-empty` (200) at
    `cdimage.ubuntu.com/releases/` from the runner, and all of them resolved from a laptop hours
    later. The issue said only "endpoint listed nothing", so what the runner was actually served --
    the one fact that tells an upstream blip from a page only the runner gets -- was never recorded.
    """
    from conftest import FakeClient
    from distro_iso_feed.models import Variant
    from distro_iso_feed.run_refresh import diagnose

    s = REGISTRY["directory_index"]()
    v = Variant(distro="x", name="y", strategy="directory_index", params={})
    parent = "https://cdimage.example/releases/"
    final = "https://cdimage.example/ubuntu/releases/"
    params = {
        "version_dir": parent,
        "index": "{version}/release/",
        "match": r"^ubuntu-[0-9.]+-desktop-arm64\.iso$",
    }
    page = (
        "<html><head><title>\n  Please wait\n</title></head>"
        '<body><a href="?C=N;O=D">n</a><a href="/ubuntu/">u</a><a href="README">r</a></body></html>'
    )

    class Redirected(FakeClient):
        """The real client follows the 301; `Response.url` is where it landed."""

        def get(self, url, headers=None, probe=False):
            r = super().get(url, headers)
            if r is not None and url == parent:
                r.url = final
            return r

    f = diagnose(s, v, params, Redirected({parent: page}))
    assert f.cause == "reachable-empty" and f.status == 200
    assert final in f.reason  # where the redirect landed, not just the configured endpoint
    assert f"{len(page)} bytes" in f.reason
    assert '"Please wait"' in f.reason  # title, whitespace collapsed
    assert "/ubuntu/, README" in f.reason  # the hrefs the lister saw (`?`-links never are)

    # A 404 serves no page, so there is nothing to name -- and a page some *earlier* fetch on the
    # same client was served must not be passed off as this endpoint's.
    client = FakeClient({"https://elsewhere.example/": "<title>Unrelated</title>"})
    client.get("https://elsewhere.example/")
    gone = diagnose(s, v, params, client)
    assert gone.cause == "reachable-empty" and gone.status == 404
    assert "served" not in gone.reason and "Unrelated" not in gone.reason


def test_diagnose_does_not_escalate_a_blip_the_re_listing_already_healed():
    """`diagnose` re-fetches, so its own trace is the *retry's*, not the failure's. On 2026-08-28
    `debian:netinst` lost three tries to `Network is unreachable`, re-listed cleanly 3s later, and
    was filed as a structural regression on the strength of the retry that worked. `attempt_class`
    carries the verdict of the fetch that actually failed."""
    from conftest import FakeClient, autoindex_html
    from distro_iso_feed.models import Variant
    from distro_iso_feed.run_refresh import diagnose

    s = REGISTRY["directory_index"]()
    v = Variant(distro="x", name="y", strategy="directory_index", params={})
    idx = "https://live.example/"
    iso = "debian-13.6.0-amd64-netinst.iso"
    good = {"index": idx, "match": r"^debian-[0-9.]+-amd64-netinst\.iso$"}

    # The incident: the resolve's fetch failed on the network, this listing finds the artifact.
    blip = diagnose(s, v, good, FakeClient({idx: autoindex_html([iso])}), "transient")
    assert blip.failure_class == "transient" and blip.cause == "attempt-transient"
    assert iso in blip.observed_candidates  # the diagnosis is still worth reading

    # Same transient attempt, but the re-listing shows the regex genuinely stopped matching. That
    # evidence holds whatever the network did -- a blip in the same run must not swallow it.
    real_break = diagnose(
        s, v, {"index": idx, "match": r"^ubuntu-.*\.iso$"},
        FakeClient({idx: autoindex_html([iso])}), "transient",
    )  # fmt: skip
    assert real_break.failure_class == "structural" and real_break.cause == "none-matched"

    # No transient attempt: the terminal branch is unchanged.
    unexplained = diagnose(s, v, good, FakeClient({idx: autoindex_html([iso])}))
    assert unexplained.failure_class == "structural" and unexplained.cause == "resolver-none"

    # 61 of 248 variants (`json_api`, `stable_symlink`) configure no `match`, so they skip the
    # selection block entirely and land in the terminal branch with nothing selected. The attempt's
    # failed fetch is then the only evidence there is.
    no_match = diagnose(s, v, {"index": idx}, FakeClient({idx: autoindex_html([iso])}), "transient")
    assert no_match.failure_class == "transient" and no_match.cause == "attempt-transient"


def test_summary_reports_no_commit_when_nothing_moved(tmp_path):
    from distro_iso_feed.run_refresh import write_summary

    p = tmp_path / "s.md"
    write_summary(p, changed=[], failed=[], total=82)
    body = p.read_text()
    assert "82/82" in body
    assert "no commit" in body


def test_summary_lists_what_retired(tmp_path):
    """A retire-only day commits, so a summary saying "no commit" would be wrong."""
    from distro_iso_feed.run_refresh import write_summary

    p = tmp_path / "s.md"
    write_summary(p, changed=[], failed=[], total=82, retired=["ghostbsd:gershwin"])
    body = p.read_text()
    assert "### Retired" in body
    assert "`ghostbsd:gershwin`" in body
    assert "no commit" not in body


def test_summary_makes_failures_actionable(tmp_path):
    from distro_iso_feed.escalate import Failure
    from distro_iso_feed.run_refresh import write_summary

    p = tmp_path / "s.md"
    f = Failure(
        key="tails:iso",
        reason="listing unreachable (ConnectTimeout): https://x/",
        failure_class="transient",
        cause="unreachable",
        regression=True,
        repro="uv run distro-iso-feed-refresh --dry-run --only tails:iso -v",
    )
    write_summary(p, changed=[], failed=[f], total=82)
    body = p.read_text()
    assert "tails:iso" in body
    assert "unreachable" in body and "transient" in body  # the class column
    assert "--dry-run --only tails:iso -v" in body  # copy-pasteable repro


def test_endpoint_of_prefers_a_fixed_url_over_an_inherited_version_dir():
    """Tumbleweed's variants sit in a block whose Leap `version_dir` they ignore. #30 sent the
    reader to the Leap directory over a Tumbleweed file."""
    from distro_iso_feed.escalate import endpoint_of

    url = "https://dl.example/tumbleweed/x-Current.iso"
    assert endpoint_of({"url": url, "version_dir": "https://dl.example/leap/"}) == url


def test_endpoint_of_prefers_the_parent_over_a_template():
    """`index` is `{version}/` for version-dir sources; printing that helps nobody."""
    from distro_iso_feed.run_refresh import endpoint_of

    assert (
        endpoint_of({"version_dir": "https://parent/", "index": "{version}/"}) == "https://parent/"
    )
    assert endpoint_of({"index": "https://flat/"}) == "https://flat/"
    assert endpoint_of({"url": "https://fixed/x.iso"}) == "https://fixed/x.iso"
    # A release taken from a product page breaks at that page first (Parrot's download page).
    assert endpoint_of({"version_page": "https://page/download/"}) == "https://page/download/"
