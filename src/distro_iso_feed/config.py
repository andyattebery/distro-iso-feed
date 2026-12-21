"""Load and validate `config/sources.yaml`.

The config is the primary human interface, so `run_discover` writes back to it and
must not destroy comments -- hence ruamel round-trip mode rather than PyYAML.

Validation is load-time and loud. A typo must not silently drop a distro from the
feed; a missing entry is indistinguishable from an upstream outage otherwise.
"""

from __future__ import annotations

import copy
import re
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML

from .arch import DEFAULT_ARCH
from .models import Source, Variant
from .select import CHANNELS
from .signing import COVERS
from .tokens import TOKEN_SOURCES

DEFAULT_UA = "distro-iso-feed/1.0 (+https://github.com/andyattebery/distro-iso-feed)"

_DISCOVER_KEYS = {
    "group",
    "group_field",
    "index",
    "extra_index",
    "match",
    "ignore",
    "arch_ignore",
    "enumerable",
    "reason",
}
_DISCOVER_REGEX_KEYS = ("group", "match")


class ConfigError(ValueError):
    pass


def _validate_discover(distro: str, discover: Any) -> None:
    """A distro either says how to enumerate itself, or says why it cannot.

    Twenty-one of twenty-seven distros once had no `discover:` block at all, so
    nothing ever enumerated them and their completeness rested on a hand audit.
    Silence was indistinguishable from "nothing to find". It is now a load error,
    which is the only version of this rule that cannot be forgotten.

    `enumerable: false` demands a `reason` because the reason is the whole product:
    it is the difference between a fact someone checked and a label someone reached
    for. Pop!_OS wore `enumerable: false` while its release sat pinned at 24.04.
    """
    if discover is None:
        raise ConfigError(
            f"{distro}: no `discover:` block. Give it `group:`, or `enumerable: false` "
            f"with a `reason:` saying what you checked."
        )
    if not isinstance(discover, dict):
        raise ConfigError(f"{distro}: `discover:` must be a mapping")

    if unknown := set(discover) - _DISCOVER_KEYS:
        raise ConfigError(
            f"{distro}: unknown discover key(s) {', '.join(sorted(unknown))}; "
            f"known: {', '.join(sorted(_DISCOVER_KEYS))}"
        )

    # `arch_ignore` is the arch analog of `ignore`, but exact arch names -- a token
    # (`i686`, `x86_64_v2`) or a canonical (`ppc64le`) -- not filename regexes, because the
    # arch space is a small closed set. It makes declining a proposed arch STICKY: without it,
    # every arch left out of a variant's `arches` map is re-proposed on every discovery run.
    # Validated even under `enumerable: false`, since arch discovery runs off the `arches` map
    # independently of variant enumeration (Ubuntu discovers arches while `enumerable: false`).
    arch_ignore = discover.get("arch_ignore")
    if arch_ignore is not None and (
        not isinstance(arch_ignore, list) or not all(str(a).strip() for a in arch_ignore)
    ):
        raise ConfigError(f"{distro}: discover.arch_ignore must be a list of non-empty arch names")

    if discover.get("enumerable") is False:
        if not str(discover.get("reason") or "").strip():
            raise ConfigError(f"{distro}: `enumerable: false` needs a non-empty `reason:`")
        # Both would be true of no source: a listing you can read and cannot read.
        if extra := {"group", "index"} & set(discover):
            raise ConfigError(
                f"{distro}: `enumerable: false` contradicts {', '.join(sorted(extra))}"
            )
        return

    if not str(discover.get("group") or "").strip():
        raise ConfigError(f"{distro}: `discover:` needs `group:`, or `enumerable: false`")

    # A broken regex here would otherwise surface only in the weekly discovery run,
    # as a distro that silently proposes nothing.
    for key in _DISCOVER_REGEX_KEYS:
        if pattern := discover.get(key):
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ConfigError(f"{distro}: discover.{key} is not a valid regex: {exc}") from exc
    for pattern in discover.get("ignore") or []:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ConfigError(f"{distro}: discover.ignore {pattern!r}: {exc}") from exc


def _validate_discovery_surface(distro: str, block: dict) -> None:
    """A pure fixed-URL (`stable_symlink`) distro cannot enumerate new members from its own
    variants: `candidates` returns one fixed URL, not a listing (and `token.repo`/atom lists a
    repo's *versions*, not sibling editions). So if it declares a `group` -- i.e. wants variant
    discovery -- it must also point discovery at a directory via `discover.index` or `extra_index`,
    or discovery silently finds nothing forever, indistinguishable from "nothing to find".

    Exempt: `enumerable: false` (opted out), and mixed-strategy distros (openSUSE -- its
    `directory_index` Leap variants enumerate a listing, so the block already has a real surface).
    """
    discover = block.get("discover") or {}
    if discover.get("enumerable") is False or not discover.get("group"):
        return
    variants = block.get("variants") or {}
    strategies = {(v or {}).get("strategy") or block.get("strategy") for v in variants.values()}
    if strategies == {"stable_symlink"} and not (
        discover.get("index") or discover.get("extra_index")
    ):
        raise ConfigError(
            f"{distro}: a fixed-URL (stable_symlink) distro with a `group` cannot enumerate new "
            f"members from its variants; give `discover.index` or `discover.extra_index` a listing "
            f"URL, or set `enumerable: false` with a reason."
        )


def yaml_rt() -> YAML:
    y = YAML()
    y.preserve_quotes = True
    y.width = 4096
    y.indent(mapping=2, sequence=4, offset=2)
    return y


def load_raw(path: Path) -> Any:
    return yaml_rt().load(path.read_text(encoding="utf-8"))


def _merge(*layers: dict | None) -> dict:
    out: dict = {}
    for layer in layers:
        if layer:
            out.update(layer)
    return out


_FPR_RE = re.compile(r"^[0-9A-Fa-f]{40}$")


def _validate_signing_key(distro: str, sk: Any) -> None:
    """A `signing_key` pins the GPG key the build verifies against. A malformed pin
    is worse than none -- it makes a consumer reject a valid key -- so it is a load
    error, not a runtime surprise.
    """
    if sk is None:
        return
    if not isinstance(sk, dict):
        raise ConfigError(f"{distro}: `signing_key` must be a mapping")
    if unknown := set(sk) - {"url", "fingerprint", "covers"}:
        raise ConfigError(f"{distro}: unknown signing_key key(s) {', '.join(sorted(unknown))}")
    if not str(sk.get("url") or "").strip():
        raise ConfigError(f"{distro}: signing_key needs a `url`")
    if not _FPR_RE.match(str(sk.get("fingerprint") or "")):
        raise ConfigError(f"{distro}: signing_key `fingerprint` must be 40 hex chars")
    if sk.get("covers") not in COVERS:
        raise ConfigError(
            f"{distro}: signing_key `covers` must be one of {', '.join(sorted(COVERS))}"
        )


def _validate_torrent_only(distro: str, variant: str, params: dict) -> None:
    """A torrent-only variant selects the `.torrent`, because no ISO exists to select.

    Its `match` runs against the listing, where the artifact is `x.iso.torrent`. Point
    it at `x.iso` and resolution fetches an ISO and tries to bencode it -- gigabytes
    down the wire to learn what a regex could have said at load time.
    """
    if not params.get("torrent_only"):
        return
    match = str(params.get("match") or "")
    if not match.endswith(r"\.torrent$"):
        raise ConfigError(
            f"{distro}:{variant}: `torrent_only` needs a `match` ending in "
            rf"`\.torrent$`; got {match!r}"
        )


def _validate_channel(distro: str, variant: str, params: dict) -> None:
    """`channel` narrows a version list to `lts` or `latest` (see `select.by_channel`).

    Validated here, on the *merged* variant params, because `channel` is set per variant while
    `signing_key` sits on the distro -- `_validate_signing_key` runs per source and cannot see it.
    An unknown value used to fall through `by_channel` to "no filter", so `channel: lastest`
    behaved exactly like `latest` and said nothing.
    """
    channel = params.get("channel")
    if channel is None:
        return
    if channel not in CHANNELS:
        raise ConfigError(
            f"{distro}:{variant}: `channel` must be one of {', '.join(sorted(CHANNELS))}; "
            f"got {channel!r}"
        )


def _validate_version_page(distro: str, variant: str, params: dict) -> None:
    """`version_page` takes a `directory_index` release from the ISO a product page links (Parrot).

    It reads the release out of the linked filename, so it needs `version_pattern`; and it replaces
    the version-dir listing and the index template outright, so a `version_dir`,
    `version_dir_match` or `index` beside it would be dead config that reads as if it still
    decided something. Both are load errors here rather than a resolve-time `KeyError` or a silent
    no-op.
    """
    if not params.get("version_page"):
        return
    if not params.get("version_pattern"):
        raise ConfigError(
            f"{distro}:{variant}: `version_page` needs a `version_pattern` -- the release is read "
            f"from the filename of the ISO the page links"
        )
    if leftover := [k for k in ("version_dir", "version_dir_match", "index") if k in params]:
        raise ConfigError(
            f"{distro}:{variant}: `version_page` replaces "
            f"{', '.join(f'`{k}`' for k in leftover)} -- remove them"
        )


def _validate_download_url(distro: str, variant: str, strategy: str, params: dict) -> None:
    """`download_url` links the ISO on a different host from the listing that names it (Clonezilla).

    Only `directory_index` reads it: every other strategy already takes its link from the listing or
    from a fixed `url`, so here it would be dead config that reads as if it decided the link. And a
    template that names no release links the same file forever, however the listing moves.
    """
    link = params.get("download_url")
    if link is None:
        return
    if strategy != "directory_index":
        raise ConfigError(
            f"{distro}:{variant}: `download_url` needs `strategy: directory_index`; "
            f"{strategy} finds its own link"
        )
    if not any(field in str(link) for field in ("{filename}", "{stem}", "{version}")):
        raise ConfigError(
            f"{distro}:{variant}: `download_url` links one release forever without a "
            f"`{{filename}}`, `{{stem}}` or `{{version}}`; got {link!r}"
        )


def _validate_signing_surface(distro: str, variant: str, params: dict) -> None:
    """A `signing_key` with nothing to verify is a lie the feed tells about itself.

    `verify_signing_key` bails the moment `release.signature_url` is None -- for *every* `covers`
    mode -- so a pin without a `sig`/`sig_url` can never publish. The 8 `opensuse:leap-*` variants
    did exactly this: `covers: checksums` and a real fingerprint, no `sig`, silently serving
    `verify: checksum` while the config implied `gpg`.

    Merged params again: openSUSE puts `signing_key` on the distro and `sig` on the variant, so
    only here are both visible at once.
    """
    if not params.get("signing_key"):
        return
    if not (params.get("sig") or params.get("sig_url")):
        raise ConfigError(
            f"{distro}:{variant}: `signing_key` needs a `sig` or `sig_url` -- without a signature "
            f"to check, the pin can never verify and the entry silently degrades to `checksum`"
        )


# The strategies that hand `sums` straight to `integrity.fetch_sums`.
_SUMS_LIST_STRATEGIES = frozenset({"directory_index", "page_index"})


def _validate_sums(distro: str, variant: str, strategy: str, params: dict) -> None:
    """A `sums` list names alternatives, and only `fetch_sums` knows how to try them.

    `sourceforge` and `stable_symlink` format `sums` as a string themselves, so a list there would
    otherwise surface as an AttributeError at resolve time. An empty list would read as "no
    checksum configured", which is a different statement from the one its author meant. A signature
    over the checksum file is out too: `signing` derives that file from `sig`, which names one
    sidecar, so if the second alternative won it would report a false REJECTED.
    """
    sums = params.get("sums")
    if not isinstance(sums, list):
        return
    if strategy not in _SUMS_LIST_STRATEGIES:
        raise ConfigError(
            f"{distro}:{variant}: a `sums` list needs one of "
            f"{', '.join(sorted(_SUMS_LIST_STRATEGIES))}; {strategy} takes a single name"
        )
    if not sums or not all(isinstance(name, str) and name for name in sums):
        raise ConfigError(f"{distro}:{variant}: a `sums` list needs one or more non-empty names")
    covers = (params.get("signing_key") or {}).get("covers")
    if covers and covers != "image":
        raise ConfigError(
            f"{distro}:{variant}: a `sums` list cannot be signed (`covers: {covers}`): "
            "`sig` names one sidecar"
        )


def _validate_token(distro: str, variant: str, params: dict) -> None:
    """A `token:` block names where a `stable_symlink` variant reads its change-token.

    A typo'd `from` used to fall through silently to the sidecar branch and resolve the wrong
    token (or none). Validating it against `tokens.TOKEN_SOURCES` at load makes an unknown source
    a loud error instead. Absent `from` defaults to `sidecar_filename`, which is valid.
    """
    token = params.get("token")
    if not isinstance(token, dict):
        return
    source = token.get("from", "sidecar_filename")
    if source not in TOKEN_SOURCES:
        raise ConfigError(
            f"{distro}:{variant}: unknown token `from: {source}`; "
            f"known: {', '.join(sorted(TOKEN_SOURCES))}"
        )


def substitute(node: dict, tokens: list[tuple[str, str]]) -> dict:
    """Rewrite every string leaf of `node`, applying each `(old, new)` replacement in order.

    Recursive rather than a fixed field list so it reaches wherever an author put a token -- a
    path segment (`index`), a filename regex (`match`), a checksum-file name (`sums`), a label.
    Deep-copies, so the source is untouched. This is the one substitution primitive: config-load
    arch expansion, arch discovery, variant discovery (token-diff synthesis), and family discovery
    (clone-a-model) all go through it, so they substitute identically.
    """

    def walk(value):
        if isinstance(value, str):
            for old, new in tokens:
                value = value.replace(old, new)
            return value
        if isinstance(value, dict):
            return {k: walk(v) for k, v in value.items()}
        if isinstance(value, list):
            return [walk(v) for v in value]
        return value

    return walk(copy.deepcopy(node))


def substitute_token(params: dict, token: str) -> dict:
    """The single-token `{token}` -> upstream-token specialization used by config-load expansion
    and arch discovery (`{token}` appears only where the author wrote it)."""
    return substitute(params, [("{token}", token)])


def _validate_arches(distro: str, variant: str, arches: Any) -> None:
    """`arches` is a `{canonical: value}` map -- e.g. `{x86_64: amd64, aarch64: arm64}`.

    The canonical name is the identity/display (x86_64 stays implicit in the key). The value is
    either a **token** string substituted into `{token}` across the params, or an **override dict**
    `{token: <tok>, <param>: <override>, ...}` for an arch that lives on a different host/tree
    (Ubuntu's cdimage, Tumbleweed's `/ports/`, FreeBSD's spellings) -- the token defaults to the
    canonical name and the rest are params merged in for that arch.
    """
    if not isinstance(arches, dict) or not arches:
        raise ConfigError(f"{distro}:{variant}: `arches` must be a non-empty map")
    for canonical, value in arches.items():
        if not str(canonical).strip():
            raise ConfigError(f"{distro}:{variant}: `arches` has an empty arch name")
        if isinstance(value, dict):
            if not str(value.get("token", canonical)).strip():
                raise ConfigError(f"{distro}:{variant}:{canonical}: override `token` is empty")
        elif not str(value).strip():
            raise ConfigError(f"{distro}:{variant}:{canonical}: `arches` token is empty")


_FAMILY_KEYS = {"root", "member_match", "model", "ignore"}


def _validate_families(families: Any, distro_names: set[str]) -> None:
    """A `families:` entry lets discovery propose a whole new distro block for a new member of a
    listable root, cloned from a `model` sibling. Validated loudly at load time (a typo must not
    silently disable family discovery), but NOT returned -- only `run_discover` consumes it, off the
    raw doc, so `load()`'s signature is unchanged and refresh/audit are untouched.
    """
    if families is None:
        return
    if not isinstance(families, dict):
        raise ConfigError("`families:` must be a mapping")
    for name, fam in families.items():
        if not isinstance(fam, dict):
            raise ConfigError(f"family {name}: must be a mapping")
        if unknown := set(fam) - _FAMILY_KEYS:
            raise ConfigError(
                f"family {name}: unknown key(s) {', '.join(sorted(unknown))}; "
                f"known: {', '.join(sorted(_FAMILY_KEYS))}"
            )
        if not str(fam.get("root") or "").strip():
            raise ConfigError(f"family {name}: needs a `root:` URL")
        pattern = str(fam.get("member_match") or "")
        if not pattern.strip():
            raise ConfigError(f"family {name}: needs a `member_match:` regex")
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ConfigError(f"family {name}: member_match is not a valid regex: {exc}") from exc
        if fam.get("model") not in distro_names:
            raise ConfigError(
                f"family {name}: `model` {fam.get('model')!r} is not a configured distro"
            )
        if not isinstance(fam.get("ignore") or [], list):
            raise ConfigError(f"family {name}: `ignore` must be a list")


def load(path: Path, known_strategies: set[str]) -> tuple[dict, list[Source]]:
    raw = load_raw(path)
    if not raw or "distros" not in raw:
        raise ConfigError(f"{path}: no `distros:` block")

    defaults = dict(raw.get("defaults") or {})
    defaults.setdefault("user_agent", DEFAULT_UA)
    defaults.setdefault("arch", DEFAULT_ARCH)
    default_params = dict(defaults.get("params") or {})

    sources: list[Source] = []
    for distro, block in (raw["distros"] or {}).items():
        if not isinstance(block, dict):
            raise ConfigError(f"{distro}: block must be a mapping")

        _validate_discover(distro, block.get("discover"))
        _validate_discovery_surface(distro, block)
        _validate_signing_key(distro, (block.get("params") or {}).get("signing_key"))

        distro_strategy = block.get("strategy")
        distro_params = dict(block.get("params") or {})
        variants_raw = block.get("variants") or {}
        if not variants_raw:
            raise ConfigError(f"{distro}: no variants")

        variants: list[Variant] = []
        for name, vraw in variants_raw.items():
            vraw = dict(vraw or {})
            # §6, as amended: exactly one strategy resolvable *per variant*.
            # openSUSE is the reason -- Leap lists a directory, Tumbleweed is a
            # fixed URL, and nobody thinks openSUSE is two projects.
            strategy = vraw.pop("strategy", None) or distro_strategy
            if not strategy:
                raise ConfigError(
                    f"{distro}:{name}: no strategy (set one on the distro or the variant)"
                )
            if strategy not in known_strategies:
                raise ConfigError(
                    f"{distro}:{name}: unknown strategy {strategy!r}; "
                    f"known: {', '.join(sorted(known_strategies))}"
                )

            label = vraw.pop("label", None)
            mirror = bool(vraw.pop("mirror", block.get("mirror", False)))
            arches = vraw.pop("arches", None)
            params = _merge(default_params, distro_params, vraw.pop("params", None), vraw)
            _validate_torrent_only(distro, name, params)
            _validate_sums(distro, name, strategy, params)
            _validate_token(distro, name, params)
            _validate_channel(distro, name, params)
            _validate_version_page(distro, name, params)
            _validate_download_url(distro, name, strategy, params)
            _validate_signing_surface(distro, name, params)

            if arches is not None:
                # One Variant per architecture. The map is {canonical: upstream-token}: the
                # canonical name (x86_64/aarch64/...) drives the key/display, the token
                # (amd64/arm64/...) is substituted into the URL/filename fields. x86_64 keeps
                # the bare key (see models.arch_tag), so adding arches never moves an existing id.
                _validate_arches(distro, name, arches)
                for canonical, value in arches.items():
                    if isinstance(value, dict):
                        token = str(value.get("token", canonical))
                        overrides = {k: v for k, v in value.items() if k != "token"}
                        per = substitute_token({**params, **overrides}, token)
                    else:
                        per = substitute_token(params, str(value))
                    per["arch"] = canonical
                    _validate_sums(distro, name, strategy, per)
                    variants.append(
                        Variant(distro, name, strategy, per, label, mirror, arch=canonical)
                    )
            else:
                params.setdefault("arch", defaults["arch"])
                variants.append(
                    Variant(distro, name, strategy, params, label, mirror, arch=params["arch"])
                )

        sources.append(
            Source(
                name=distro,
                variants=tuple(variants),
                page_url=block.get("page_url"),
                discover=dict(block.get("discover") or {}),
            )
        )

    _validate_families(raw.get("families"), {s.name for s in sources})
    return defaults, sources
