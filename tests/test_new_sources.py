"""Novel source shapes and their shipped-config checks.

The BSDs and Parrot:
- OpenBSD: arch is a PATH segment (`7.9/{arch}/`) and the version is the DIRECTORY name (the
  filename `install79.iso` has no dotted version), so resolution leans on `version_dir` with no
  `version_pattern`.
- NetBSD: arch is a FILENAME token in one `images/` dir, and the version dir is prefixed
  (`NetBSD-10.1`), which `version_key` must still sort numerically.
- Parrot: one clearsigned `signed-hashes.txt` lists md5+sha256+sha512 for each ISO; the parser
  must publish the strongest it lists (sha512). The release is the one the download page links
  (`version_page`), never the newest `iso/` dir, which holds staged, unannounced releases.

GhostBSD/XCP-ng/Qubes/Gentoo/ChimeraOS (resolve the shipped config's own expanded params):
- XCP-ng: a two-group `version_pattern` so a re-hash refresh `…20250606.2` outsorts `…20250606`
  (a single group makes the older ISO parse as a higher `Version` tier and wrongly win).
- Qubes: a `<hash> *<name>` DIGESTS with both sha256 and sha512; the parser keeps sha512.
- Gentoo: the clearsigned `.sha256` (single 64-hex), NOT `.DIGESTS` whose SHA512/BLAKE2B both
  read as 128 hex; the datestamp is the change-token; arm64 via arches.
- ChimeraOS: `github_releases` with `honor_prerelease_flag` (bare-date tags carry no signal) and
  an aggregate `sums_asset` (see test_client_and_discover for the resolve).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from conftest import FakeClient, atom_feed, autoindex_html, sf_rss
from distro_iso_feed import config, run_discover
from distro_iso_feed.audit import skipped_releases
from distro_iso_feed.config import ConfigError, load, load_raw
from distro_iso_feed.models import Release, Variant
from distro_iso_feed.propose_variants import propose_for
from distro_iso_feed.run_refresh import diagnose
from distro_iso_feed.strategies import REGISTRY
from distro_iso_feed.strategies.base import variant_key
from distro_iso_feed.strategies.torrent import attach_torrent
from test_torrents import benc

DI = REGISTRY["directory_index"]


# --------------------------------------------------------------- shipped config expands right

CONFIG = Path(__file__).resolve().parents[1] / "config" / "sources.yaml"


def _variants(distro: str) -> dict:
    _, sources = load(CONFIG, set(REGISTRY))
    return {v.key: v for v in next(s for s in sources if s.name == distro).variants}


def test_openbsd_config_expands_install_and_cd_over_two_arches():
    v = _variants("openbsd")
    # `<=` not `==`: a discovery PR may add arches/editions. Pin that these expand, not that
    # they are the only ones (the shipped config is append-only; see the {token}/arches mechanics).
    assert {"openbsd:install", "openbsd:install:aarch64", "openbsd:cd", "openbsd:cd:aarch64"} <= set(v)
    # aarch64 substitutes the path segment; x86_64 stays implicit in the key.
    assert "/amd64/" in v["openbsd:install"].params["index"]
    assert "/arm64/" in v["openbsd:install:aarch64"].params["index"]
    assert "version_pattern" not in v["openbsd:install"].params  # version comes from the dir


def test_netbsd_config_expands_one_install_over_amd64_and_evbarm_aarch64():
    v = _variants("netbsd")
    assert {"netbsd:install", "netbsd:install:aarch64"} <= set(v)
    assert "-amd64\\.iso$" in v["netbsd:install"].params["match"]
    assert "-evbarm-aarch64\\.iso$" in v["netbsd:install:aarch64"].params["match"]


def test_parrot_config_is_clearsigned_with_six_editions():
    v = _variants("parrot")
    assert {
        f"parrot:{e}"
        for e in ("home", "security", "spin-htb", "spin-mate", "spin-lxqt", "spin-enlightenment")
    } <= set(v)
    assert v["parrot:home"].params["signing_key"]["covers"] == "clearsigned"


def test_parrot_enlightenment_follows_the_7_5_rename_to_ewm():
    """Parrot 7.5 renamed the Enlightenment spin's ISO `spin-ewm` (echo-iso-build 178b9e05,
    2026-12-02: "enlightenment renamed to ewm to fix build errors (name too long)"). A variant key
    is permanent, so the old key selects the new name -- and only it does: a second key for the
    same ISO would publish it twice."""
    iso = "Parrot-spin-ewm-7.5_amd64.iso"
    hits = [key for key, var in _variants("parrot").items() if re.search(var.params["match"], iso)]
    assert hits == ["parrot:spin-enlightenment"]


# ------------------------------------------------------------------------ resolve mechanics

OB = "https://ob.example/pub/OpenBSD/"
OB_PARAMS = {"version_dir": OB, "version_dir_match": r"^\d+\.\d+$", "sums": "SHA256"}


def _openbsd_client() -> FakeClient:
    arch = OB + "7.9/amd64/"
    return FakeClient(
        {
            OB: autoindex_html(["7.8/", "7.9/", "packages/"]),  # packages/ excluded by the pattern
            arch: autoindex_html(["install79.iso", "cd79.iso", "install79.img", "SHA256"]),
            arch + "SHA256": f"SHA256 (install79.iso) = {'a' * 64}\nSHA256 (cd79.iso) = {'b' * 64}\n",
        }
    )


def test_openbsd_resolves_version_from_dir_and_bsd_checksum():
    params = {**OB_PARAMS, "index": "7.9/amd64/", "match": r"^install\d+\.iso$", "arch": "x86_64"}
    r = DI().resolve("openbsd", "install", params, _openbsd_client())
    assert r.filename == "install79.iso"
    assert r.version == "7.9"  # from the directory name, not the filename
    assert (r.checksum, r.checksum_algo) == ("a" * 64, "sha256")  # BSD-format SHA256


NB = "https://nb.example/pub/NetBSD/"
NB_PARAMS = {
    "version_dir": NB,
    "version_dir_match": r"^NetBSD-[0-9.]+$",
    "sums": "SHA512",
    "version_pattern": r"NetBSD-([0-9.]+)-",
}


def _netbsd_client() -> FakeClient:
    images = NB + "NetBSD-10.1/images/"
    sha = (
        f"SHA512 (NetBSD-10.1-amd64.iso) = {'a' * 128}\n"
        f"SHA512 (NetBSD-10.1-evbarm-aarch64.iso) = {'b' * 128}\n"
        f"SHA512 (NetBSD-10.1-evbarm-aarch64eb.iso) = {'c' * 128}\n"
    )
    return FakeClient(
        {
            NB: autoindex_html(["NetBSD-9.4/", "NetBSD-10.0/", "NetBSD-10.1/"]),
            images: autoindex_html(
                ["NetBSD-10.1-amd64.iso", "NetBSD-10.1-evbarm-aarch64.iso",
                 "NetBSD-10.1-evbarm-aarch64eb.iso", "SHA512"]
            ),
            images + "SHA512": sha,
        }
    )


def test_netbsd_sorts_prefixed_dirs_and_aarch64_excludes_the_eb_decoy():
    # aarch64 token is the literal `evbarm-aarch64`; the anchored match must NOT catch `aarch64eb`.
    params = {**NB_PARAMS, "index": "NetBSD-10.1/images/",
              "match": r"^NetBSD-[0-9.]+-evbarm-aarch64\.iso$", "arch": "aarch64"}
    r = DI().resolve("netbsd", "install", params, _netbsd_client())
    assert r.filename == "NetBSD-10.1-evbarm-aarch64.iso"  # not ...-aarch64eb.iso
    assert r.version == "10.1"  # newest prefixed dir sorted numerically
    assert (r.checksum, r.checksum_algo) == ("b" * 128, "sha512")


PA = "https://parrot.example/iso/"
# A clearsigned-shaped multi-algo hashes file (the wrapper lines are ignored by the parser).
PARROT_HASHES = (
    "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n"
    "Parrot OS 7.3\n\nmd5\n"
    f"{'a' * 32}  Parrot-home-7.3_amd64.iso\n\nsha256\n"
    f"{'b' * 64}  Parrot-home-7.3_amd64.iso\n\nsha512\n"
    f"{'c' * 128}  Parrot-home-7.3_amd64.iso\n"
    "-----BEGIN PGP SIGNATURE-----\n\niQIz...\n-----END PGP SIGNATURE-----\n"
)


def test_parrot_publishes_the_strongest_hash_from_the_multi_algo_file():
    params = {
        "version_dir": PA, "version_dir_match": r"^[0-9.]+$", "index": "{version}/",
        "sums": "signed-hashes.txt", "version_pattern": r"-([0-9.]+)_amd64",
        "match": r"^Parrot-home-[0-9.]+_amd64\.iso$",
    }
    client = FakeClient(
        {
            PA: autoindex_html(["7.2/", "7.3/"]),
            PA + "7.3/": autoindex_html(["Parrot-home-7.3_amd64.iso", "signed-hashes.txt"]),
            PA + "7.3/signed-hashes.txt": PARROT_HASHES,
        }
    )
    r = DI().resolve("parrot", "home", params, client)
    assert r.filename == "Parrot-home-7.3_amd64.iso" and r.version == "7.3"
    assert (r.checksum, r.checksum_algo) == ("c" * 128, "sha512")  # md5/sha256 present but sha512 wins


# Parrot's release is the one its download page links, never the newest dir under iso/ -----------

PAGE = "https://parrot.example/download/"
PARROT_PAGE_PARAMS = {
    "version_page": PAGE, "sums": "signed-hashes.txt", "version_pattern": r"-([0-9.]+)_amd64",
    "match": r"^Parrot-home-[0-9.]+_amd64\.iso$",
}


def _link(path: str) -> str:
    return f'<a class="MuiButton" href="{PA}{path}">Download</a>'


def _parrot_dirs() -> dict:
    """iso/7.3/ (announced, clearsigned hashes) beside iso/7.4/ (staged: md5-only, unsigned) --
    BOTH fully populated, so only the version source decides which one is published."""
    return {
        PA: autoindex_html(["7.2/", "7.3/", "7.4/"]),
        PA + "7.3/": autoindex_html(
            ["Parrot-home-7.3_amd64.iso", "Parrot-security-7.3_amd64.iso", "signed-hashes.txt"]
        ),
        PA + "7.3/signed-hashes.txt": PARROT_HASHES,
        PA + "7.4/": autoindex_html(
            ["Parrot-home-7.4_amd64.iso", "Parrot-security-7.4_amd64.iso", "signed-hashes.txt"]
        ),
        PA + "7.4/signed-hashes.txt": f"Parrot OS 7.4\n\nmd5\n{'6' * 32}  Parrot-home-7.4_amd64.iso\n",
    }


def test_parrot_takes_the_release_its_download_page_links_not_the_newest_dir():
    """2026-10-02: Parrot staged 7.4 in iso/7.4/ -- an unsigned, md5-only hashes file -- while its
    download page still offered 7.3, and the newest-dir listing published the staged release. The
    page is the announcement. It links only the Security ISO; that ISO's directory holds them all."""
    client = FakeClient({PAGE: _link("7.3/Parrot-security-7.3_amd64.iso"), **_parrot_dirs()})
    r = DI().resolve("parrot", "home", dict(PARROT_PAGE_PARAMS), client)
    assert (r.filename, r.version) == ("Parrot-home-7.3_amd64.iso", "7.3")
    assert (r.checksum, r.checksum_algo) == ("c" * 128, "sha512")
    assert r.download_url == PA + "7.3/Parrot-home-7.3_amd64.iso"
    assert not any(u.startswith(PA + "7.4/") for u in client.requested)  # staging never read


def test_version_page_linking_two_releases_takes_the_newest():
    page = _link("7.3/Parrot-security-7.3_amd64.iso") + _link("7.4/Parrot-security-7.4_amd64.iso")
    client = FakeClient({PAGE: page, **_parrot_dirs()})
    assert DI().resolve("parrot", "home", dict(PARROT_PAGE_PARAMS), client).version == "7.4"


def test_version_page_skips_a_linked_dir_that_lacks_the_edition():
    """Same rule as `version_dir`: the newest LINKED dir that actually holds this edition."""
    dirs = _parrot_dirs()
    dirs[PA + "7.4/"] = autoindex_html(["Parrot-security-7.4_amd64.iso"])  # no Home in 7.4
    page = _link("7.3/Parrot-security-7.3_amd64.iso") + _link("7.4/Parrot-security-7.4_amd64.iso")
    client = FakeClient({PAGE: page, **dirs})
    assert DI().resolve("parrot", "home", dict(PARROT_PAGE_PARAMS), client).version == "7.3"


def test_version_page_reads_a_torrent_only_link():
    """`page_index` matches the ISO name inside `….iso.torrent`; the directory is the same."""
    client = FakeClient({PAGE: _link("7.3/Parrot-security-7.3_amd64.iso.torrent"), **_parrot_dirs()})
    assert DI().resolve("parrot", "home", dict(PARROT_PAGE_PARAMS), client).version == "7.3"


def test_version_page_with_no_release_link_resolves_nothing():
    """A redesign that drops the link must fail loudly, never fall back to the staging dir."""
    client = FakeClient({PAGE: "<html><body>Download Parrot</body></html>", **_parrot_dirs()})
    assert DI().resolve("parrot", "home", dict(PARROT_PAGE_PARAMS), client) is None


def test_discovery_reads_the_announced_dir_and_keeps_two_pages_apart():
    """Discovery and audit list through the same lookup, so they see 7.3 and never the staged 7.4.
    And two variants with different pages are two listings, not one."""
    page2 = "https://parrot.example/download/next/"
    client = FakeClient(
        {
            PAGE: _link("7.3/Parrot-security-7.3_amd64.iso"),
            page2: _link("7.4/Parrot-security-7.4_amd64.iso"),
            **_parrot_dirs(),
        }
    )
    one = {c.name for c in DI().enumerate_all("parrot", [dict(PARROT_PAGE_PARAMS)], {}, client)}
    assert "Parrot-home-7.3_amd64.iso" in one and "Parrot-home-7.4_amd64.iso" not in one
    two = {
        c.name
        for c in DI().enumerate_all(
            "parrot", [dict(PARROT_PAGE_PARAMS), {**PARROT_PAGE_PARAMS, "version_page": page2}],
            {}, client,
        )
    }  # fmt: skip
    assert "Parrot-home-7.4_amd64.iso" in two


def test_diagnose_a_version_page_that_times_out_is_transient():
    v = Variant(distro="parrot", name="home", strategy="directory_index", params={})
    f = diagnose(DI(), v, dict(PARROT_PAGE_PARAMS), FakeClient(fail={PAGE: "ConnectTimeout"}))
    assert f.failure_class == "transient"


def test_diagnose_a_version_page_without_a_release_link_is_structural_at_the_page():
    v = Variant(distro="parrot", name="home", strategy="directory_index", params={})
    client = FakeClient({PAGE: "<html><body>redesigned</body></html>", **_parrot_dirs()})
    f = diagnose(DI(), v, dict(PARROT_PAGE_PARAMS), client)
    assert f.failure_class == "structural" and f.endpoint == PAGE  # where a human looks first


def test_version_page_misconfig_is_a_load_error():
    ok = {"version_page": PAGE, "version_pattern": r"-([0-9.]+)_amd64"}
    config._validate_version_page("d", "v", ok)
    config._validate_version_page("d", "v", {})  # most sources have no version_page
    with pytest.raises(ConfigError, match="version_pattern"):
        config._validate_version_page("d", "v", {"version_page": PAGE})
    for leftover in ("version_dir", "version_dir_match", "index"):
        with pytest.raises(ConfigError, match=leftover):
            config._validate_version_page("d", "v", {**ok, leftover: "x"})


def test_a_version_page_block_without_a_pattern_fails_the_load(tmp_path):
    """The validator runs inside `load`, not only when called by hand: a block that forgets its
    `version_pattern` never reaches a run."""
    cfg = tmp_path / "sources.yaml"
    cfg.write_text(
        "distros:\n  parrot:\n    strategy: directory_index\n"
        "    discover: {enumerable: false, reason: fixture}\n"
        "    params:\n"
        '      version_page: "https://parrot.example/download/"\n'
        "      match: '^Parrot-home-[0-9.]+_amd64\\.iso$'\n"
        "    variants:\n      home: {label: Parrot Home}\n"
    )
    with pytest.raises(ConfigError, match="version_pattern"):
        load(cfg, set(REGISTRY))


def test_shipped_parrot_config_resolves_the_announced_release():
    """The shipped block's own params, at the real URLs: the download page links 7.3, the iso/
    listing offers a newer staged dir, and 7.3 is what resolves."""
    real = "https://deb.parrot.sh/parrot/iso/"
    page = '<a href="https://deb.parrot.sh/parrot/iso/7.3/Parrot-security-7.3_amd64.iso">Download</a>'
    client = FakeClient(
        {
            "https://www.parrotsec.org/download/": page,
            real: autoindex_html(["7.3/", "7.4/"]),
            real + "7.3/": autoindex_html(["Parrot-home-7.3_amd64.iso", "signed-hashes.txt"]),
            real + "7.3/signed-hashes.txt": PARROT_HASHES,
            real + "7.4/": autoindex_html(["Parrot-home-7.4_amd64.iso", "signed-hashes.txt"]),
        }
    )
    params = dict(_variants("parrot")["parrot:home"].params)
    r = DI().resolve("parrot", "home", params, client)
    assert r.version == "7.3" and r.checksum_algo == "sha512"
    assert not any(u.startswith(real + "7.4/") for u in client.requested)


# ------------------------------------------------------------------------------- EndeavourOS

EOS_INDEX = "https://ftp.belnet.be/mirror/endeavouros/iso/"
EOS_ISO = "EndeavourOS_Titan-Nova-2026.08.15.iso"


@pytest.mark.parametrize("suffix", [".sha512sum", ".sha512"])
def test_endeavouros_takes_either_sidecar_name(suffix):
    """Upstream has moved each way: Mercury `.sha512sum`, Titan `.sha512`, Titan-Nova `.sha512sum`."""
    v = _variants("endeavouros")["endeavouros:default"]
    client = FakeClient(
        {
            EOS_INDEX: autoindex_html([EOS_ISO]),
            f"{EOS_INDEX}{EOS_ISO}{suffix}": f"{'a' * 128}  {EOS_ISO}",
        }
    )
    rel = DI().resolve("endeavouros", v.name, dict(v.params), client)
    assert rel.checksum == "a" * 128
    assert rel.checksum_algo == "sha512"


# ----------------------------------------------------------------------------- openSUSE Leap
#
# 16.x replaced `iso/` with `offline/`, holding both installers. `leap-dvd` and `leap-net` keep their
# keys and follow them. The name without a build number carries no change-token, so it must lose.

LEAP = "https://download.opensuse.org/distribution/leap/"
LEAP_DIR = f"{LEAP}16.1/offline/"


def _leap_client() -> FakeClient:
    isos = [
        f"Leap-16.1-{kind}-installer-{arch}-Build60.2.install.iso"
        for kind in ("offline", "online")
        for arch in ("x86_64", "aarch64")
    ]
    decoys = ["Leap-16.1-offline-installer-x86_64.install.iso", f"{isos[0]}.mirrorlist"]
    return FakeClient(
        {
            LEAP: autoindex_html(["15.6/", "16.0/", "16.1/"]),
            LEAP_DIR: autoindex_html(decoys + isos),
            **{f"{LEAP_DIR}{i}.sha512": f"{'a' * 128}  {i}" for i in isos},
        }
    )


@pytest.mark.parametrize(
    ("key", "filename"),
    [
        ("opensuse:leap-dvd", "Leap-16.1-offline-installer-x86_64-Build60.2.install.iso"),
        ("opensuse:leap-net", "Leap-16.1-online-installer-x86_64-Build60.2.install.iso"),
        ("opensuse:leap-dvd:aarch64", "Leap-16.1-offline-installer-aarch64-Build60.2.install.iso"),
    ],
)
def test_leap_follows_the_16_installer_layout(key, filename):
    v = _variants("opensuse")[key]
    rel = DI().resolve("opensuse", v.name, dict(v.params), _leap_client())
    assert rel.filename == filename
    assert rel.version == "16.1-60.2"
    assert rel.checksum_algo == "sha512"
    assert rel.signature_url == f"{LEAP_DIR}{filename}.sha512.asc"


# ------------------------------------------------------------------- "unstable" as a prerelease


def test_bazzite_token_skips_unstable_tags():
    """The ISO is the stable one, so the token must be too. `unstable-` builds land several times a
    day, and each one republished a stable ISO that had not changed under a version it never was."""
    v = _variants("bazzite")["bazzite:desktop"]
    client = FakeClient(
        {
            "https://github.com/ublue-os/bazzite/releases.atom": atom_feed(
                [
                    "unstable-45.20261105.4: Unstable (F45.20261105, #fa3f615)",
                    "testing-45.20261105: Testing (F45.20261105, #91f8041)",
                    "45.20261104: Stable (F45.20261104)",
                ]
            ),
            v.params["url"] + "-CHECKSUM": f"{'a' * 64}  bazzite-stable-amd64.iso",
        }
    )
    rel = REGISTRY[v.strategy]().resolve("bazzite", v.name, dict(v.params), client)
    assert rel.version == "45.20261104"


def test_neon_unstable_channel_still_resolves():
    """The one tracked variant with `unstable` in its name. It is a fixed URL, so the filter never
    sees it, and this pins that: if it ever goes through `choose`, it would vanish."""
    v = _variants("kde-neon")["kde-neon:dev"]
    assert "neon-unstable-dev-current.iso" in v.params["url"]
    sidecar = v.params["url"].removesuffix(".iso") + ".sha256sum"
    client = FakeClient({sidecar: f"{'a' * 64}  neon-unstable-dev-20260831-1139.iso"})
    rel = REGISTRY[v.strategy]().resolve("kde-neon", v.name, dict(v.params), client)
    assert rel.version == "20260831-1139"


def test_opnsense_rc_dir_is_not_skipped_release():
    """`26.7/` holds only `-26.7.r1-` files while 26.7 is in RC, for weeks, twice a year. `.r1` is no
    global prerelease marker, since it is Q4OS's revision, so the shipped config has to say so."""
    source = _source("opnsense")
    root = source.variants[0].params["version_dir"]
    client = FakeClient(
        {
            root: autoindex_html(["26.1/", "26.7/"]),
            f"{root}26.1/": autoindex_html(["OPNsense-26.1.6-dvd-amd64.iso.bz2"]),
            f"{root}26.7/": autoindex_html(["OPNsense-26.7.r1-dvd-amd64.iso.bz2"]),
        }
    )
    assert skipped_releases(source, client) == []


def test_qubes_torrent_is_named_after_the_stem():
    """Qubes drops the `.iso`: `Qubes-R4.3.2-x86_64.torrent`. The config asked for `….iso.torrent`
    from the day it was added, so the torrent never reached the feed and nothing said so."""
    v = _variants("qubes")["qubes:iso"]
    base = "https://ftp.qubes-os.org/iso/"
    iso = "Qubes-R4.3.2-x86_64.iso"
    torrent = benc(
        {
            "announce": "http://bt.example/a",
            "info": {"name": iso, "length": 700, "piece length": 1, "pieces": b"\0" * 20},
        }
    )
    release = Release(
        distro="qubes", variant="iso", version="4.3.2", title="Qubes 4.3.2 (x86_64)",
        filename=iso, download_url=base + iso, checksum="a" * 128, checksum_algo="sha512",
    )  # fmt: skip
    client = FakeClient({f"{base}Qubes-R4.3.2-x86_64.torrent": torrent})
    assert attach_torrent(client, release, dict(v.params)).torrent_url == (
        f"{base}Qubes-R4.3.2-x86_64.torrent"
    )


AURORA_ATOM = "https://github.com/ublue-os/aurora/releases.atom"


@pytest.mark.parametrize(
    ("key", "iso"),
    [
        ("aurora:stable", "aurora-stable-x86_64.iso"),
        ("aurora:nvidia-open", "aurora-nvidia-open-stable-x86_64.iso"),
    ],
)
def test_aurora_follows_the_webui_rename(key, iso):
    """Aurora dropped `-webui` from its filenames. The old ISO and its checksum both went 404."""
    v = _variants("aurora")[key]
    client = FakeClient(
        {
            AURORA_ATOM: atom_feed(["stable-20261103.1: Stable (F44.20261103, #b1b2d87)"]),
            f"https://dl.getaurora.dev/{iso}-CHECKSUM": f"{'a' * 64}  {iso}",
        }
    )
    rel = REGISTRY[v.strategy]().resolve("aurora", v.name, dict(v.params), client)
    assert rel.filename == iso
    assert rel.checksum == "a" * 64


@pytest.mark.parametrize(
    ("name", "key"),
    [
        ("aurora-nvidia-open-stable-x86_64.iso", "nvidia-open"),
        ("aurora-dx-stable-webui-x86_64.iso", "dx"),  # the old shape must not go blind either
    ],
)
def test_aurora_discovery_sees_either_filename_shape(name, key):
    m = re.search(_source("aurora").discover["group"], name)
    assert m and variant_key(m) == key


TW = "https://download.opensuse.org/tumbleweed/iso/"
TW_PORTS = "https://download.opensuse.org/ports/aarch64/tumbleweed/iso/"


@pytest.mark.parametrize(
    ("key", "index", "iso"),
    [
        ("opensuse:tumbleweed-dvd", TW, "openSUSE-Tumbleweed-DVD-x86_64-Snapshot20261105-Media.iso"),
        (
            "opensuse:tumbleweed-dvd:aarch64",
            TW_PORTS,
            "openSUSE-Tumbleweed-DVD-aarch64-Snapshot20261020-Media.iso",
        ),
    ],
)
def test_tumbleweed_dvd_reads_the_newest_dated_build(key, index, iso):
    """The DVD lags the rest of a snapshot, and while it does `-Current.iso` 404s although the last
    dated build sits beside it. That failed the job on 2026-11-06 and 2026-11-08 and left the feed's
    link dead. This block's Leap `version_dir` must not be walked either."""
    v = _variants("opensuse")[key]
    others = ["openSUSE-Tumbleweed-NET-x86_64-Current.iso", "openSUSE-Tumbleweed-NET-x86_64-Snapshot20261107-Media.iso"]
    client = FakeClient(
        {
            index: autoindex_html([iso, f"{iso}.sha256", f"{iso}.torrent", *others]),
            f"{index}{iso}.sha256": f"{'a' * 64}  {iso}",
        }
    )
    rel = DI().resolve("opensuse", v.name, dict(v.params), client)
    assert rel.filename == iso
    assert rel.version == iso.split("-")[-2]
    assert rel.checksum == "a" * 64
    assert not any("/leap/" in u for u in client.requested)


# ------------------------------------------------------------------------------------- Tails

TAILS_PAGE = "https://tails.net/install/download/index.en.html"
TAILS_ISO = "https://download.tails.net/tails/stable/tails-amd64-7.16/tails-amd64-7.16.iso"


def test_tails_follows_the_announced_release():
    """`/tails/stable/` listed 7.14 and a dead 7.15.1 while this page offered 7.16, and the feed
    quietly walked back from 7.15.1 to 7.14. The signature link comes after the ISO on purpose:
    its URL must not be read as a second, wrong ISO."""
    v = _variants("tails")["tails:iso"]
    page = (
        f'<a href="{TAILS_ISO}">Download</a>'
        '<a href="https://tails.net/torrents/files/tails-amd64-7.16.iso.sig">signature</a>'
    )
    rel = REGISTRY[v.strategy]().resolve("tails", v.name, dict(v.params), FakeClient({TAILS_PAGE: page}))
    assert rel.version == "7.16"
    assert rel.download_url == TAILS_ISO
    assert rel.checksum is None  # Tails publishes a signature and no checksum file
    # Where the page links it: the mirror pool can lack a `.sig`, which would read as REJECTED.
    assert rel.signature_url == "https://tails.net/torrents/files/tails-amd64-7.16.iso.sig"


# ------------------------------------------------------------------------------ Fedora Atomic
#
# A captured shape of releases.json after Fedora 45: `-ostree-` ISOs became `-Installer-` ones,
# two subvariants were renamed, and the older rows stay listed, so a selector left behind keeps
# resolving the old release with no failure to notice.

FEDORA = "https://fedoraproject.org/releases.json"


def _fedora_row(version: str, arch: str, subvariant: str, filename: str) -> dict:
    return {
        "version": version,
        "arch": arch,
        "link": f"https://dl.example/{filename}",
        "variant": subvariant,
        "subvariant": subvariant,
        "sha256": "a" * 64,
        "size": "1",
    }


FEDORA_ROWS = [
    _fedora_row(ver, arch, sub, name)
    for ver, arch, sub, name in [
        ("44", "x86_64", "Silverblue", "Fedora-Silverblue-ostree-x86_64-44-1.7.iso"),
        ("44", "aarch64", "Silverblue", "Fedora-Silverblue-ostree-aarch64-44-1.7.iso"),
        ("44", "x86_64", "Kinoite", "Fedora-Kinoite-ostree-x86_64-44-1.7.iso"),
        ("44", "x86_64", "COSMIC-Atomic", "Fedora-COSMIC-Atomic-ostree-x86_64-44-1.7.iso"),
        ("44", "x86_64", "Sericea", "Fedora-Sericea-ostree-x86_64-44-1.7.iso"),
        ("44", "x86_64", "Onyx", "Fedora-Onyx-ostree-x86_64-44-1.7.iso"),
        ("45 Beta", "x86_64", "Silverblue", "Fedora-Silverblue-Installer-45-1.3.x86_64.iso"),
        ("45", "x86_64", "Silverblue", "Fedora-Silverblue-QCOW-45-1.4.x86_64.qcow2"),
        ("45", "x86_64", "Silverblue", "Fedora-Silverblue-x86_64-45.1.4.ociarchive"),
        ("45", "x86_64", "Silverblue", "Fedora-Silverblue-Installer-45-1.4.x86_64.iso"),
        ("45", "aarch64", "Silverblue", "Fedora-Silverblue-Installer-45-1.4.aarch64.iso"),
        ("45", "x86_64", "Kinoite", "Fedora-Kinoite-Installer-45-1.4.x86_64.iso"),
        ("45", "x86_64", "COSMIC-Atomic", "Fedora-CosmicAtomic-Installer-45-1.4.x86_64.iso"),
        ("45", "x86_64", "Sway-Atomic", "Fedora-Sway-Atomic-x86_64-45.1.4.ociarchive"),
        ("45", "x86_64", "Sway-Atomic", "Fedora-SwayAtomic-Installer-45-1.4.x86_64.iso"),
        ("45", "x86_64", "Budgie-Atomic", "Fedora-BudgieAtomic-Installer-45-1.4.x86_64.iso"),
    ]
]


@pytest.mark.parametrize(
    ("key", "filename"),
    [
        ("fedora:silverblue", "Fedora-Silverblue-Installer-45-1.4.x86_64.iso"),
        ("fedora:silverblue:aarch64", "Fedora-Silverblue-Installer-45-1.4.aarch64.iso"),
        ("fedora:kinoite", "Fedora-Kinoite-Installer-45-1.4.x86_64.iso"),
        ("fedora:cosmic-atomic", "Fedora-CosmicAtomic-Installer-45-1.4.x86_64.iso"),
        ("fedora:sericea", "Fedora-SwayAtomic-Installer-45-1.4.x86_64.iso"),
        ("fedora:onyx", "Fedora-BudgieAtomic-Installer-45-1.4.x86_64.iso"),
    ],
)
def test_fedora_atomic_variants_follow_the_45_installer_rename(key, filename):
    v = _variants("fedora")[key]
    client = FakeClient({FEDORA: json.dumps(FEDORA_ROWS)})
    rel = REGISTRY["json_api"]().resolve("fedora", v.name, dict(v.params), client)
    assert rel.filename == filename
    assert rel.version == "45-1.4"


# ---------------------------------------------------------------------------------- Bluestar
#
# A captured shape of the 2026-11-05 feed: upstream split into editions, and two names in it are
# not editions at all. `sonicde-580xx` ran an older base and has since been retired.

BS_FEED = "https://sourceforge.net/projects/bluestarlinux/rss?path=/distro"
BS_MD5 = "0c365dc3c17b05a4b276c579168b01da"
BS_ISOS = [
    "/distro/bslx-plasma-7.2.14-1-2026.11.01-x86_64.iso",
    "/distro/bslx-sonicde-7.2.14-1-2026.11.01-x86_64.iso",
    "/distro/bslx-sonicde-7.2.11-12-2026.11.01-x86_64.iso",
    "/distro/bslx-sonicde-580xx-7.2.11-4-2026.10.26-x86_64.iso",
    "/distro/bslx-sonicde-7.2.11-580xx-2026.10.22-x86_64.iso",  # a one-off spelling
    "/distro/bslx-7.2.3-1-2026.09.04-x86_64.iso",  # the pre-split name
]


def _bluestar_client() -> FakeClient:
    sums = {
        f"https://sourceforge.net/projects/bluestarlinux/files{p.removesuffix('.iso')}.md5/download": BS_MD5
        for p in BS_ISOS
    }
    return FakeClient({BS_FEED: sf_rss(BS_ISOS), **sums})


def _source(distro: str):
    _, sources = load(CONFIG, set(REGISTRY))
    return next(s for s in sources if s.name == distro)


@pytest.mark.parametrize(
    ("key", "filename", "version"),
    [
        ("bluestar:default", "bslx-plasma-7.2.14-1-2026.11.01-x86_64.iso", "7.2.14-1-2026.11.01"),
        ("bluestar:sonicde", "bslx-sonicde-7.2.14-1-2026.11.01-x86_64.iso", "7.2.14-1-2026.11.01"),
    ],
)
def test_bluestar_resolves_each_edition_from_a_mixed_feed(key, filename, version):
    v = _variants("bluestar")[key]
    rel = REGISTRY["sourceforge"]().resolve("bluestar", v.name, dict(v.params), _bluestar_client())
    assert rel.filename == filename
    assert rel.version == version
    assert rel.checksum_algo == "md5"


def test_bluestar_discovery_sees_every_edition():
    """Neither the pre-split name nor the one-off spelling is an edition."""
    source = _source("bluestar")
    found = REGISTRY["sourceforge"]().discover_all(
        "bluestar", [dict(v.params) for v in source.variants], source.discover, _bluestar_client()
    )
    assert {s.variant for s in found} == {"plasma", "sonicde", "sonicde-580xx"}


def test_bluestar_sonicde_580xx_is_reproposed_if_upstream_publishes_it(tmp_path, monkeypatch):
    """Upstream never said 580xx was dropped: it built none after 2026-10-26 and cleared the old
    files. Retiring it on that is only safe because a returning `bslx-sonicde-580xx-<ver>` ISO
    reaches the weekly PR on its own. Through `main`, so `selected()` keeps `plasma` (tracked as
    `default`) out, as live. The copy drops the variant first, so the discover PR that re-adds
    it passes here too."""
    doc = load_raw(CONFIG)
    doc["distros"]["bluestar"]["variants"].pop("sonicde-580xx", None)
    cfg = tmp_path / "sources.yaml"
    with cfg.open("w", encoding="utf-8") as fh:
        config.yaml_rt().dump(doc, fh)
    pages = _bluestar_client().pages

    class OneShot(FakeClient):
        def __init__(self, *a, **k):
            super().__init__(pages)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

    monkeypatch.setattr(run_discover, "Client", OneShot)
    pr = tmp_path / "pr.md"
    argv = ["--dry-run", "--only", "bluestar", "--config", str(cfg), "--pr-body", str(pr)]
    assert run_discover.main(argv) == 0

    body = pr.read_text()
    assert "| `bluestar:sonicde-580xx` |" in body
    assert "`bslx-sonicde-580xx-7.2.11-4-2026.10.26-x86_64.iso`" in body
    assert "bluestar:plasma" not in body
    assert "## Could not synthesize" not in body


def test_sourceforge_groups_can_match_a_full_path():
    """Candidates here are paths (`/distro/bslx-...`), so a `^bslx` group matches nothing, ever.

    Discovery then reports "no new variants" instead of an error, which is how Bluestar's split
    into editions went unproposed for two months while the feed served the last pre-split ISO.
    """
    _, sources = load(CONFIG, set(REGISTRY))
    groups = {
        s.name: s.discover["group"]
        for s in sources
        if s.variants[0].strategy == "sourceforge" and s.discover.get("group")
    }
    assert groups
    assert not {n: g for n, g in groups.items() if g.startswith("^") and not g.startswith("^/")}


# ------------------------------------------------- GhostBSD / XCP-ng / Qubes / Gentoo / ChimeraOS
#
# Resolve tests drive the SHIPPED config's own expanded params against fixture bytes at the real
# URLs, so a regression in the block itself (not just a hand-built dict) fails here.


GHOSTBSD_LATEST = "https://download.ghostbsd.org/releases/amd64/latest/"


@pytest.mark.parametrize(
    ("key", "iso"),
    [
        ("ghostbsd:mate", "GhostBSD-26.3.R15.1p6.iso"),
        ("ghostbsd:xfce", "GhostBSD-26.3.R15.1p6-XFCE.iso"),
    ],
)
def test_ghostbsd_takes_either_separator_before_the_base(key, iso):
    """26.3 is `26.3.R15.1p6`; every release before it was `26.2-R15.1p6`. The dir, the files,
    the download page and the announcement all agree, so this is the name, not a slip."""
    v = _variants("ghostbsd")[key]
    isos = ["GhostBSD-26.3.R15.1p6.iso", "GhostBSD-26.3.R15.1p6-XFCE.iso"]
    client = FakeClient(
        {
            GHOSTBSD_LATEST: autoindex_html(isos + [f"{i}.sha256" for i in isos]),
            **{f"{GHOSTBSD_LATEST}{i}.sha256": f"SHA256 ({i}) = {'f' * 64}" for i in isos},
        }
    )
    rel = DI().resolve("ghostbsd", v.name, dict(v.params), client)
    assert rel.filename == iso
    assert rel.version == "26.3.R15.1p6"


@pytest.mark.parametrize(
    ("name", "key"),
    [
        ("GhostBSD-26.3.R15.1p6-XFCE.iso", "xfce"),
        ("GhostBSD-26.3.R15.1p6-GERSHWIN.iso", "gershwin"),
        ("GhostBSD-26.2-R15.1p6-XFCE.iso", "xfce"),
    ],
)
def test_ghostbsd_discovery_sees_either_separator(name, key):
    m = re.search(_source("ghostbsd").discover["group"], name)
    assert m and variant_key(m) == key


def test_ghostbsd_gershwin_is_reproposed_if_upstream_publishes_it():
    """Upstream never said Gershwin was dropped; 26.2 just shipped without it. Retiring it on that
    evidence is only safe because a returning ISO reaches the weekly PR on its own."""
    source = _source("ghostbsd")
    idx = "https://download.ghostbsd.org/releases/amd64/latest/"
    isos = [
        "GhostBSD-26.3-R15.2p1.iso",
        "GhostBSD-26.3-R15.2p1-XFCE.iso",
        "GhostBSD-26.3-R15.2p1-GERSHWIN.iso",
    ]
    client = FakeClient(
        {
            idx: autoindex_html(isos),
            **{f"{idx}{i}.sha256": f"SHA256 ({i}) = {'f' * 64}" for i in isos},
        }
    )
    strategy = REGISTRY["directory_index"]()
    params = [dict(v.params) for v in source.variants]
    specs = strategy.discover_all("ghostbsd", params, source.discover, client)
    specs = [s for s in specs if s.variant not in {v.name for v in source.variants}]
    candidates = strategy.enumerate_all("ghostbsd", params, source.discover, client)

    good, bad = propose_for(source, specs, candidates, load_raw(CONFIG), client)

    assert [p.variant for p in good] == ["gershwin"]
    assert "GERSHWIN" in good[0].node["params"]["match"]
    assert not bad


def test_ghostbsd_config_and_resolve_bare_iso_bsd_sidecar_no_signature():
    v = _variants("ghostbsd")
    assert set(v) == {"ghostbsd:mate", "ghostbsd:xfce"}
    idx = "https://download.ghostbsd.org/releases/amd64/latest/"
    iso = "GhostBSD-26.1-R15.0p2.iso"
    client = FakeClient(
        {
            idx: autoindex_html([iso, "GhostBSD-26.1-R15.0p2-XFCE.iso", iso + ".sha256", iso + ".torrent"]),
            idx + iso + ".sha256": f"SHA256 ({iso}) = {'f' * 64}",
        }
    )
    r = DI().resolve("ghostbsd", "mate", dict(v["ghostbsd:mate"].params), client)
    assert r.filename == iso  # the bare (MATE) ISO, not -XFCE
    assert r.version == "26.1-R15.0p2"
    assert (r.checksum, r.checksum_algo) == ("f" * 64, "sha256")  # BSD-format sidecar
    assert r.verify == "checksum"  # no GPG signature published


CLONEZILLA_DIR = "https://free.nchc.org.tw/clonezilla-live/stable/"
CLONEZILLA_ISO = "clonezilla-live-3.3.5-11-amd64.iso"
CLONEZILLA_ZIP = "clonezilla-live-3.3.5-11-amd64.zip"
CLONEZILLA_LINK = f"https://downloads.sourceforge.net/clonezilla/{CLONEZILLA_ISO}"
CLONEZILLA_PAGES = {
    CLONEZILLA_DIR: autoindex_html(
        ["CHECKSUMS.TXT", "CHECKSUMS.TXT.gpg", "SHA512SUMS", "SHA512SUMS.gpg", CLONEZILLA_ISO, CLONEZILLA_ZIP]
    ),
    # BLAKE2 is 128 hex too, so this file is one reordering away from being read as sha512.
    CLONEZILLA_DIR + "CHECKSUMS.TXT": f"### B2SUMS:\n{'b' * 128}  {CLONEZILLA_ISO}\n"
    f"### SHA512SUMS:\n{'a' * 128}  {CLONEZILLA_ISO}\n",
    CLONEZILLA_DIR + "SHA512SUMS": f"{'a' * 128}  {CLONEZILLA_ISO}\n{'c' * 128}  {CLONEZILLA_ZIP}\n",
}


def test_clonezilla_is_verified_beside_its_listing_and_linked_on_sourceforge():
    """#70, #71: 3.3.5-11 was stable for days while SourceForge's `clonezilla_live_stable/` still
    ended at 3.3.5-7, because upstream never moved the folder there. The listing now comes from the
    directory that also holds the checksums, so the two cannot name different releases."""
    v = _variants("clonezilla")["clonezilla:default"]
    client = FakeClient({**CLONEZILLA_PAGES, CLONEZILLA_LINK: ""})
    rel = REGISTRY[v.strategy]().resolve("clonezilla", v.name, dict(v.params), client)
    assert (rel.version, rel.filename) == ("3.3.5-11", CLONEZILLA_ISO)
    assert (rel.checksum_algo, rel.checksum) == ("sha512", "a" * 128)
    assert rel.signature_url == CLONEZILLA_DIR + "SHA512SUMS.gpg"
    assert rel.download_url == CLONEZILLA_LINK


def test_clonezilla_without_a_sourceforge_file_is_not_a_release():
    v = _variants("clonezilla")["clonezilla:default"]
    client = FakeClient(CLONEZILLA_PAGES)  # the link is unmapped -> 404
    assert REGISTRY[v.strategy]().resolve("clonezilla", v.name, dict(v.params), client) is None
    assert (CLONEZILLA_LINK, 404) in client.trace


def test_xcp_ng_resolves_the_dot2_refresh_not_the_older_decoy():
    """The review bug: with a single-group version_pattern the clean `…20250606` parses as a higher
    Version tier than `…20250606.2` and the STALE ISO wins. The shipped two-group pattern picks .2."""
    v = _variants("xcp-ng")
    assert {"xcp-ng:install", "xcp-ng:netinstall"} <= set(v)
    base = "https://mirrors.xcp-ng.org/isos/"
    d = base + "8.3/"
    client = FakeClient(
        {
            base: autoindex_html(["8.2/", "8.3/", "drivers/"]),
            d: autoindex_html(
                ["xcp-ng-8.3.0-20250606.2.iso", "xcp-ng-8.3.0-20250606.iso",
                 "xcp-ng-8.3.0-20250606-netinstall.iso", "SHA256SUMS", "SHA256SUMS.asc"]
            ),
            d + "SHA256SUMS": f"{'a' * 64}  xcp-ng-8.3.0-20250606.2.iso\n{'b' * 64}  xcp-ng-8.3.0-20250606.iso\n",
        }
    )
    r = DI().resolve("xcp-ng", "install", dict(v["xcp-ng:install"].params), client)
    assert r.filename == "xcp-ng-8.3.0-20250606.2.iso"  # the refresh, NOT the older decoy
    assert r.version == "8.3.0-20250606.2"
    assert (r.checksum, r.checksum_algo) == ("a" * 64, "sha256")
    assert r.signature_url.endswith("SHA256SUMS.asc") and r.verify == "gpg"


def test_qubes_resolves_stable_over_rc_and_keeps_sha512_from_digests():
    v = _variants("qubes")
    assert {"qubes:iso"} <= set(v)
    idx = "https://ftp.qubes-os.org/iso/"
    digests = f"{'a' * 64} *Qubes-R4.3.1-x86_64.iso\n{'b' * 128} *Qubes-R4.3.1-x86_64.iso\n"
    client = FakeClient(
        {
            idx: autoindex_html(
                ["Qubes-R4.3.1-x86_64.iso", "Qubes-R4.3.1-rc1-x86_64.iso",
                 "Qubes-R4.3.1-x86_64.iso.DIGESTS", "Qubes-R4.3.1-x86_64.iso.DIGESTS.asc"]
            ),
            idx + "Qubes-R4.3.1-x86_64.iso.DIGESTS": digests,
        }
    )
    r = DI().resolve("qubes", "iso", dict(v["qubes:iso"].params), client)
    assert r.filename == "Qubes-R4.3.1-x86_64.iso"  # not the co-located -rc1
    assert r.version == "4.3.1"
    assert (r.checksum, r.checksum_algo) == ("b" * 128, "sha512")  # sha512 beats the co-listed sha256; `*` marker parsed
    assert r.signature_url.endswith(".DIGESTS.asc") and r.verify == "gpg"


def test_gentoo_config_expands_arches_plus_livegui_and_resolves_datestamp():
    v = _variants("gentoo")
    assert {"gentoo:minimal", "gentoo:minimal:aarch64", "gentoo:livegui"} <= set(v)
    assert "/amd64/" in v["gentoo:minimal"].params["index"]
    assert "/arm64/" in v["gentoo:minimal:aarch64"].params["index"]      # {token} -> arm64 in the path
    assert "current-livegui-amd64" in v["gentoo:livegui"].params["index"]  # override, no leftover {token}
    assert "{token}" not in v["gentoo:livegui"].params["index"]

    idx = "https://distfiles.gentoo.org/releases/amd64/autobuilds/current-install-amd64-minimal/"
    iso = "install-amd64-minimal-20260712T170110Z.iso"
    clearsigned = (
        "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n# SHA256 HASH\n"
        f"{'d' * 64}  {iso}\n-----BEGIN PGP SIGNATURE-----\niQIz\n-----END PGP SIGNATURE-----\n"
    )
    client = FakeClient(
        {
            idx: autoindex_html([iso, iso + ".sha256", iso + ".DIGESTS", iso + ".asc"]),
            idx + iso + ".sha256": clearsigned,
        }
    )
    r = DI().resolve("gentoo", "minimal", dict(v["gentoo:minimal"].params), client)
    assert r.filename == iso
    assert r.version == "20260712T170110Z"  # the datestamp is the change-token
    assert (r.checksum, r.checksum_algo) == ("d" * 64, "sha256")  # clearsigned .sha256, NOT the ambiguous .DIGESTS
    assert r.signature_url.endswith(".sha256") and r.verify == "gpg"


def test_chimeraos_config_uses_github_releases_with_the_new_knobs():
    _, sources = load(CONFIG, set(REGISTRY))
    c = next(s for s in sources if s.name == "chimeraos")
    p = c.variants[0].params
    assert c.variants[0].strategy == "github_releases"
    assert p["repo"] == "ChimeraOS/install-media"
    assert p["honor_prerelease_flag"] is True and p["sums_asset"] == "sha256sum.txt"
