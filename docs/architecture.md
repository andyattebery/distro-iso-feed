# Architecture

The thing worth internalising before changing anything here:

> **A `200` is not evidence.** Neither is an RSS item count, nor "the page has no
> `.iso` links". Those are transport-level signals. Read the bytes the strategy
> would read — the atom entries, the redirect chain, the filenames, the page's own
> JavaScript.

Five wrong conclusions were reached this way. The first four during design, by trusting the
cheap signal; the fifth in production, by trusting a listing to be a listing:

| Signal trusted | What it actually was |
|---|---|
| `releases.atom` → `200` | Zero `<entry>` elements (Nobara) |
| `curl -L` → `200` | A catch-all `302`, so *every* path "exists" (elementary) |
| RSS → 100 items | An archive of versions 1–11 (Zorin) |
| Page → no `.iso` in HTML | A 95-byte `<meta refresh>` stub (Manjaro) |
| `releases.atom` → 10 valid entries | A fixed *window*, not the release list — Bazzite's stable tag had fallen off the end behind a week of `testing-` builds, and three variants stopped resolving with nothing upstream changed (`listers.atom_until_stable`) |

`distro-iso-feed-refresh --dry-run` exists to mechanise the fix: it prints the resolved
artifact — filename, version token, checksum, algorithm — and never a status code.

## The five axes

Six strategies were the starting point. Writing the sources out revealed that the
strategies are *presets*, and the real structure is a product of five orthogonal concerns:

| Axis | Module | Implementations |
|---|---|---|
| **Lister** — where candidates come from | `listers.py` | autoindex, version-dir, candidate-probe, RSS, atom, JSON, product page, GH assets, fixed URL |
| **Selector** — pick the right one | `select.py` | anchored match, decoy `ignore`, prerelease reject, max-version, dedupe |
| **Token** — where `version` comes from | `tokens.py` | filename, sidecar filename column, JSON field, atom tag |
| **Integrity** — checksum + signature | `checksums.py` (parse), `strategies/integrity.py` (fetch), `signing.py` (GPG policy) | GNU / BSD / bare-hash; algo-by-length; aggregate vs sidecar; the `covers` dispatch |
| **URL** — how to build `download_url` | strategies | from listing, template (`download_url`, for a link on another host), `/download` redirector, fixed, JSON field |

Every seeded source is a point in that space. `strategy:` in `sources.yaml` names a
preset over it, so **adding a distro stays a config edit**.

Two consequences that are not cosmetic:

- **`html_scrape` was never a strategy.** After a candidate list exists, a product
  page and an autoindex go through the identical pipeline. Only the *listing* step
  is fragile, which is why `page_index` names a lister rather than a parallel
  universe, and why the fragility is confined to one function.
- **The ublue projects are not `github_releases`.** GitHub supplies only their
  version string; the download URL is fixed on another host and the checksum is a
  sidecar beside it. That is `stable_symlink` with `token: {from: atom_tag}`.
  `github_releases` is reserved for "the artifact *is* a release asset" — MiniOS.

`discover_all` is implemented once, in `strategies/base.py`. A lister already
returns every candidate, so grouping its output gives variant discovery for free
wherever enumeration is possible — the hardest thing to design up front falls out
of the seam. That "for free" rests on one mandatory primitive: `Strategy.candidates`
is **abstract**, so a new strategy cannot ship without enumeration — a strategy that
listed nothing would make its distros silently undiscoverable, and "nothing proposed"
reads as "nothing to find", not as a bug. (`arch_tokens` keeps a `[]` default instead:
single-arch is a safe opt-out, listing nothing is not.)

## Invariants worth not breaking

**`version` is the change-token, not the marketing version.** Anything that changes
the bytes must change `version`, or `guid()` doesn't move and no subscriber ever
learns about it. Fedora proves it: `releases.json` says `44` for both the original
and a respin, while the filename and `sha256` both change. So the token is `44-1.7`.

**Three identifiers, not interchangeable.**

| | Value | Purpose |
|---|---|---|
| `state.json` key | `fedora:workstation` | one current record per **variant** |
| `Release.guid()` | `fedora:workstation:44-1.7` | identifies an **artifact**; RSS `<guid>` |
| `feed.atom_id()` | `https://github.com/…/id/fedora/workstation/44-1.7` | Atom `<id>`; an IRI |

Keying state by `guid()` would append a key per release and the feed would grow
forever — the exact bug `N=1` avoids. And the Atom id deliberately is **not** the
`raw.githubusercontent.com` URL: that embeds the host and the branch name, so
renaming `main` would change every id at once and every reader would re-notify on
the entire feed. Ids are identity; links are location. The id URL intentionally 404s.

**x86_64 is implicit in every id, so adding architectures never re-notifies.** A variant
carries an `arch`, and one rule — `models.arch_tag` — governs how it enters the keys:
**empty for x86_64, `:{arch}` otherwise**. So `fedora:workstation` stays exactly that, while
its aarch64 sibling is `fedora:workstation:aarch64`; the day a distro gains an `arches` map,
every existing x86_64 key/guid/atom-id holds still and no subscriber re-alerts. `arch_tag`
MUST be shared by `Release.state_key`, `Release.guid`, `Variant.key`, and `feed.atom_id` — it
is one function precisely because four call sites diverging would silently blank the catalog for
multi-arch rows. In config an `arches: {canonical: token}` map expands at load into one `Variant`
per arch (the canonical name keys/displays it, the upstream `token` substitutes into `{token}`
in the URL/filename fields); `"x86_64"` itself has one home, `arch.DEFAULT_ARCH`. Arch discovery
(`propose_arches.py`) then maintains the map the same way variant discovery maintains editions —
resolve-to-verify, `discover.arch_ignore` the sticky-decline for arches you don't want.

**Determinism.** No generated file contains a clock. Entry timestamps freeze at
first sight; the feed's `<updated>` is the newest entry's timestamp. A daily commit
must be *empty* when nothing moved, or `git diff` stops meaning "a distro released
something". `docs/catalog.md` is the easiest place to break this, because a build
timestamp feels natural on a docs page.

**Failure isolation.** A resolver returns `None` rather than raising. The variant's
record is left untouched, so the feed degrades to **stale, never empty**. Turning a
*structural* regression (was resolving, now isn't, or a file the config names did not
arrive) into a red job and a GitHub issue is
a separate operational layer that never touches this isolation — see
[`operations.md`](operations.md).

**`schema` is a compatibility generation, not a change counter.** `latest.json`'s
`schema` (a single integer, the `api/v1` convention) tells a consumer whether it can
still parse the feed — nothing more. The rule for whoever changes the format:

- **Adding an optional/nullable field → do not bump.** `Release.from_json` drops
  unknown keys, so a consumer written for an older `schema` keeps parsing; additions
  are the normal case and must stay invisible to it. (The torrent `1→2` and
  signing-key `2→3` bumps predated this rule and were mistakes — the feed is back to
  `schema 1`.)
- **Bump only on a breaking change** — a field removed or renamed, a field's meaning
  changed, or the top level reshaped — and say what broke in the same commit.

Consumers therefore **equality-pin `schema` and ignore fields they don't recognise**.
Full semver would be miscast here: `PATCH` is meaningless for a data shape and `MINOR`
is redundant when `from_json` already tolerates additions. `SCHEMA_VERSION` lives in
`feed.py`; it is render-only (never stored in `state.json`), so changing it moves no
timestamps.

**No source names its own release.** A missing variant is visible — nothing appears
in the feed. A **pinned** one is not: it resolves cleanly, publishes a valid
checksum, and serves a stale release forever while every check in this repo keeps
passing. Two shipped that way, `builds/24.04/intel` and `antiX-26`, and nothing here
could see either. So a release-shaped literal in `url`, `index`, `path` or `match`
is a finding: `audit.pins()` flags it, and a test asserts the real config is clean.
A variant that finds its release another way — `version_dir`, `version_page`,
`probe_versions` — is exempt, because that lookup is the mechanism, not an excuse for
the literal.

These are two independent questions, and conflating them is what let Pop's pin hide:

| | Question | Enforced by |
|---|---|---|
| Variants | can we enumerate what upstream publishes? | `config.py` requires `discover:` |
| Release | does the source find its own latest release? | `audit.pins()`, offline, in `pytest` |

**Every distro answers the enumeration question.** `discover:` is mandatory: either
a `group` regex, or `enumerable: false` with a **`reason`** saying what was checked.
Twenty-one distros once had neither, so nothing enumerated them and their
completeness rested on a hand audit done once. Silence read the same as "nothing to
find". The `reason` is the product — it separates a fact someone verified from a
label someone reached for. Pop!_OS wore `enumerable: false` while pinned to 24.04.

**A proposal is executed, not guessed.** Discovery synthesizes a config node by
diffing the new artifact's filename against the closest sibling's, substituting the
changed tokens into that sibling's YAML node, and then calling `resolve()`. It is
kept only if it resolves to *the artifact that produced the key* — a node resolving
to the sibling's ISO is a silent duplicate variant, and that is exactly what a
plausible-but-wrong substitution yields. What cannot be synthesized is reported,
never dropped. `match: TODO` made the PR a to-do list, and a to-do list is a thing
you skim: Fedora spins and Nobara editions stayed missing while that PR
sat open, accurately saying something was there.

**The discovery surface is not always the resolve surface.** Aurora resolves a fixed
URL while `dl.getaurora.dev/` is a plain index; neon resolves
`images/<edition>/<channel>/current/` while `images/` lists the editions. `discover.index`
points enumeration at the right URL, and only rows *under* that URL survive — neon's
listing carries forty links of KDE site navigation beside its five image directories.
`discover.extra_index` unions in a *second* static listing where a distro has two
enumeration surfaces at once: openSUSE reads Leap editions from its version-dir
variant listings and Tumbleweed/MicroOS editions from `/tumbleweed/iso/`, which the
fixed-URL variants never list. This need is **load-enforced**: a distro whose variants
are *all* `stable_symlink` (each lists one fixed URL, not a directory) and that declares
a `group` must carry `discover.index` or `extra_index`, or `load()` rejects it. Without a
listing surface it could only ever rediscover its configured members — silently finding
nothing new forever, indistinguishable from a distro that genuinely has nothing new.

**Discovery proposes new distros too — but only within a declared family.** The
default is still "propose new variants, never new distros," because re-adding a distro
someone deleted is a silent reversal of a decision. A `families:` entry is the bounded
exception: a listable `root` (`cdimage.ubuntu.com/`) whose subdirectories are members,
and a `model` distro to clone. A member config does not yet track is proposed as a
whole new block — the model's node with the member name substituted throughout — and,
like every proposal, only after it `resolve()`s live. That resolve is the filter
(`ubuntu-server` has no `-desktop-` ISO, infra dirs have none at all); the family's
`ignore` list covers the rest and is the sticky-decline, so a deleted flavor and an EOL
one like `ubuntu-gnome` (which still resolves a 2016 ISO) stay out. The label and
`page_url` are best-effort from the member name and flagged for review; the resolved
`version_dir`/`match` are correct. `propose_families.py` is the block-level analog of
`propose_arches.py`.

**A torrent names its own payload, and that is the only trustworthy name for it.**
For a `torrent_only` variant, `filename` is `info.name` read out of the `.torrent`.
Stripping `.torrent` off the URL is a guess, and it breaks the moment a project
names the two differently — Fedora publishes `Fedora-Workstation-Live-x86_64-44.torrent`
for `Fedora-Workstation-Live-44-1.7.x86_64.iso`.

**Two checksums, for two different files.** `checksum` always describes `filename`
(the ISO); `torrent_checksum` always describes `torrent_url` (the `.torrent`). Kali's
signed `SHA256SUMS` lists both, so looking one up under the other's name publishes a
valid, well-formed, wrong hash. The summary prints them as `sha256:` and
`torrent-sha256:` so a consumer greps one and cannot pick up the other.

**A torrent verifies itself against itself.** Its piece hashes prove the payload
matches *that torrent file* — they say nothing about whether the torrent is the
project's. A tampered one is perfectly self-consistent and every client reports
success. So where an upstream signs a hash of the torrent, `resolve()` fetches the
bytes and checks them, and returns `None` on mismatch. This is the only place in the
codebase that verifies a payload rather than republishing a checksum. Where no such
hash exists (AnduinOS), `verify` is `torrent`: the infohash covers every piece, on
trust-on-first-use, and the summary says so rather than claiming `checksum`.

**The GPG pin is verified at build, or it is not published.** Distros with `verify: gpg`
carry `signing_key_url` + `signing_key_fingerprint` so a consumer can pin the key (MX is
the exception — see below). A hand-entered fingerprint the feed merely forwards is only
as good as the data entry, so `verify_signing_key` (`signing.py` — the GPG *policy* layer over the `gpgverify.py` wrappers)
proves the chain every build before publishing the pin — three shapes, by what and how the
signature covers:

- **`checksums`** (debian, kali, ubuntu and its ten flavors, mint, opensuse, rocky, clonezilla — a detached sig
  over a small `SHA*SUMS`/`CHECKSUM`): `gpgv` the file under *only* the pinned key and confirm
  the feed's published `checksum` is inside it. This authenticates the checksum the feed
  ships — the one place the feed proves its own integrity data, not just forwards it.
  (`fetch_integrity` also takes absolute `sums_url`/`sig_url`, for the SourceForge and GitHub-asset
  strategies, whose sidecars are not `urljoin`-relative.)
- **`image`** (arch, tails, manjaro, endeavouros, kde-neon, antix, cachyos, proxmox,
  openmediavault, truenas — the sig signs the multi-GB ISO the build never downloads): confirm
  the signature's *issuer* is the pinned key (primary **or a subkey** — Tails signs with a
  subkey). Full verification is the consumer's job once it has the ISO. (TrueNAS's key expired
  in 2023, which image-mode tolerates — it reads the issuer fingerprint, never `gpgv`s data.)
- **`clearsigned`** (almalinux, gentoo, parrot — the signature and the `CHECKSUM`/`signed-hashes.txt`
  body are one inline-signed file, with no detached sig): read the checksum from **gpg's extracted
  payload** (the signed region only), never the raw file — text appended after the signature block
  leaves the inner signature Good, so a raw match would accept injected lines. Same guarantee as
  `checksums` delivered inline, so it publishes `signature_target: checksums`.

**A verified release is never replaced by one that fails verification.** The gate says why a
pin failed (`cause`):
- `foreign-signer` — a signature by another key; the only cause that can be a rotation;
- `bad-signature` — the pin's own signature no longer checks out: mirror skew, a damaged
  signature file, or tampering;
- `unsigned` — no signature at all. Parrot staged 7.4 with a plain-text, md5-only
  `signed-hashes.txt`.
- `key-url` — the key URL no longer serves the pin;
- `checksum-absent` — the signed file doesn't list the artifact.

A 4xx on the key, signature or signed file is evidence, exactly as a 4xx is for a resolve. A
network blip, or a gpg that can't read the signature, is couldn't-check (DEFERRED). Either way the
runner keeps the last gpg-verified record untouched, pin included. A keyserver blip once let
`enrich` strip 118 pins in one run. The new release is adopted on the first run where it verifies,
and a REJECTED one opens an issue meanwhile. A 403 re-checking the release the record already
carries (same version and URL, checksum unchanged or not fetched) opens nothing: that is a host
refusing this client, as clonezilla.org's CDN refused GitHub runners for #38, #39 and #64, not
evidence about a release verified when the feed first published it. A 404 there, or a refused new
release (#42), still opens one.

One exception: couldn't-check at an **unchanged** URL (a stable symlink, a respin) publishes
unpinned as before, because the kept checksum would no longer match the bytes behind it. A
REJECTED release is held even there, on purpose: bytes nobody vouched for then fail the kept
checksum, which is failing closed. With no verified record to keep, a REJECTED release degrades
to `checksum` rather than publish a pin that doesn't verify. `distro-iso-feed-audit` re-runs the
same gate; `--strict` fails on any bad pin. The RHEL rebuilds (Rocky, AlmaLinux) sign per
**major** and track the newest one. So the day a new major ships signed by a new key, the feed
keeps the previous major (still verified), and the issue asks for the new key's provenance; once
the fingerprint is bumped, the new major flows.

**Three data facts this surfaced, all real.** Void's `sha256sum.sig` is **signify /
minisign, not OpenPGP** — its `verify: gpg` was wrong, corrected to `checksum`. And
**MX signs different variants with different developer keys** — there is no single MX
distro key to pin, so MX keeps `verify: gpg` with no pin (the honest "can't source one
key" path) rather than a pin that would fail half its variants. And **Proxmox
double-signs every signature** with its current (Trixie) and legacy (Bookworm) release
keys at once; `gpgv` rejects a file the moment one of its signatures is from a key not in
the keyring, so checksums-mode cannot verify `SHA256SUMS.asc` under a single pin. Proxmox
is `image` instead — the per-ISO `.asc` is checked by *issuer* (Trixie is listed first),
which never runs `gpgv` over the file. (`download.proxmox.com` is also the feed's one
`http://` source: its TLS cert covers only the CDN hosts it redirects to, not the apex,
which serves directly over http; the ISO is GPG-signed regardless.)

**List and verify on one host.** Two hosts publish at different times. Clonezilla was listed on
SourceForge and verified on clonezilla.org until upstream moved only the second to 3.3.5-11. The
feed stayed on 3.3.5-7, and its checksum file no longer listed that release (#70, #71). Both now come
from one directory. A *link* may live elsewhere (`download_url`), because the resolver asks whether
it works: a dead one keeps the old entry and opens an issue.

**RSS 2.0 permits one `<enclosure>` per item.** Atom permits several. That asymmetry,
not preference, is why torrents get their own `feed/torrent.rss` instead of riding
along in `feed.rss`. A co-located entry (Debian, Ubuntu, Arch, openSUSE, Proxmox) emits two
`rel="enclosure"` links in `feed.xml` and its single ISO enclosure in `feed.rss`.

**Three retrieval channels, picked by field presence — no consumer logic.** An entry
carries any of: direct (`download_url` + `checksum`/`signature_url`), torrent file
(`torrent_url` + `torrent_size`/`torrent_checksum`), swarm (`magnet_uri` +
`info_hash`). The invariants: `torrent_url` present ⟹ `magnet_uri` present (a
`.torrent` yields a magnet), but **not** the converse — a magnet-only source sets
`magnet_uri` with no `torrent_url`, and `feed.rss` must still emit that item (a
magnet is not an RSS enclosure) or the "consistent output" promise breaks. At least
one channel is always present. `verify` is the strongest: `gpg` > `checksum` >
`torrent` > `none` — attaching an unsigned torrent to a signed ISO never lowers it.

**Co-located torrents attach by version, not filename.** `attach_torrent` enriches an
already-resolved ISO. The check is `release.version in info.name`, not equality:
openSUSE resolves the `-Current.iso` symlink while its torrent names the dated
snapshot, so equality would reject a good torrent. It is a *right-release* test;
integrity is the checksum's job. A bad torrent never costs an entry its direct download,
but the config named it, so one that is missing or fails its signed checksum fails the run.
Only a timeout, or a torrent that lags and names an older release, returns quietly.

**Enrichment adds a field without a re-notify.** `state.update()` keys on `version`
and `hash`; attaching a torrent moves neither, so it would never persist.
`state.enrich()` rewrites the record while preserving `seen` — so every feed
`<updated>` holds still and no subscriber re-alerts. The migration that added
torrents to sixteen existing entries moved not one timestamp.

## The checksum-format zoo

Three formats, all live:

```
<hash>  <name>                          GNU  — most sources
SHA256 (<name>) = <hash>                BSD  — FreeBSD only
<hash>                                  bare — Batocera's .md5, no filename column
```

Plus the traps: algorithms are told apart by **exact hex length** (md5 32, sha1 40,
sha256 64, sha512 128), because Garuda co-publishes a `.iso.sha1` beside its
`.iso.sha256` and the weaker one must never win. Nobara's filename column reads
`./Nobara-…iso`, so a leading `./` is normalised away. Q4OS publishes **one
aggregate** `md5sum.txt` covering every release including `i386` and older versions,
so "the first hash" would attach an i386 checksum to an x64 ISO.

And the one that looks like a bug but is the mechanism: for `stable_symlink`, the
sidecar's filename column **deliberately differs** from the download filename. neon
serves `neon-user-desk-current.iso` while its sidecar names
`neon-user-desk-20261018-1825.iso`. That mismatch is where the change-token comes
from, so `checksums.sole()` accepts a single-entry sidecar regardless of its name.

`verify` is derived, never configured: signature ⇒ `gpg`, else checksum ⇒
`checksum`, else `none`. Tails signs without publishing a checksum, so a signature
does not imply one. The `verify: none` path currently has no seeded source, but it
is built and tested — a source can lose its checksums upstream at any time, and the
`WARNING: no published checksum` line is what stands between that and a silently
unverifiable entry. Do not delete it as dead code.

## Adding a source

1. Add a block to `config/sources.yaml`.
2. `uv run distro-iso-feed-refresh --dry-run --only <distro>` and read the artifact it prints.
3. Anchor `match`. Then look at what else lives in that directory and put every
   **decoy** in `ignore` — decoys belong there and not only in `match`, because
   `match` guards the feed while `ignore` guards the weekly discovery PR.
4. Write the `discover:` block. It is mandatory and `load()` rejects the config
   without it: either a `group` regex that yields the variant keys you configured,
   or `enumerable: false` with a `reason` recording what you actually checked.
   A single-artifact source (Arch, Tails) still gets a `group` — one that proposes
   nothing today and catches a genuinely new edition tomorrow. Calling it
   unenumerable would hide a fact behind a label.
5. `uv run distro-iso-feed-audit --only <distro>` — it must report nothing. A
   finding here means the `group` regex produces a key you did not configure.
6. Add a fixture-backed test if the source has an unusual shape.

`load()` is deliberately loud, and rejects at parse time — not silently on discovery
day — a missing `discover:` block, a `covers:` outside `{checksums, image, clearsigned}`,
an unknown `token: {from:}` (a typo used to fall through to the sidecar reader and resolve
the wrong token), and the fixed-URL enumeration case above.

A genuinely new upstream *shape* needs a new **lister**, not a new strategy. A new
strategy is only warranted when the URL-building rule itself is new.

## Sources considered and not seeded

Recorded so nobody re-investigates them. Several look trivially addable.

| Source | Why not |
|---|---|
| **elementary** | Releases carry zero assets. The download host mints an expiring per-visitor link (`…/download/<base64-unix-timestamp>/…iso`), and the untokenized path is a catch-all `302` — so *any* filename appears to 200 under `curl -L`, including ones that do not exist. Its newest tags are RCs, and GitHub reports `8.1.0-rc3` with `prerelease: false`, so that flag cannot be used either. |
| **Zorin** | The download page exposes no ISO link (downloads run through a Paddle checkout), and its SourceForge project `zorin-os` is an **archive**: versions 1, 10, 11 and a `16-Core-Beta`, with `/17` and `/18` empty. The 100-item RSS feed is what makes it look usable. |
| **SparkyLinux** | No `.iso` in its SourceForge RSS at any path tried. |
| **PikaOS** | `pika-os.com/download` 404s and there is no releases feed. |
| **uCore** | Neither `download.ublue.it` nor `dl.ucore.dev` resolves. Bazzite, Bluefin and Aurora are all seeded; uCore alone has no reachable host. |
| **BigLinux** | No SourceForge project under `biglinux`, `biglinux-iso` or `big-linux`. |
| **Manjaro via SourceForge** | `manjarolinux` exists with 32 ISOs, and every one is a `-pre` prerelease. Skipping betas leaves nothing, so Manjaro stays a `page_index` source. |
| **openSUSE Leap `-Current.iso`** | Exists, but is not linked from the index, so `directory_index` cannot see it. The listed `Build710.3-Media.iso` carries a better change-token anyway. |
| **pfSense CE** | The current CE (2.8.1) is gated behind Netgate's store/installer with no direct public link, and the sole public autoindex (`atxfiles.netgate.com`) is frozen at 2.7.2 — seeding it would serve a stale release. No community mirror checked carries the current ISO. OPNsense covers the firewall niche. |
| **openSUSE Aeon / Kalpa** | MicroOS is seeded (fixed `-Current.iso`, `stable_symlink`). Aeon is still Release Candidate and self-distributes via `aeondesktop.github.io` — its openSUSE OBS `iso/` dir is empty; Kalpa is Alpha and its OBS `iso/` path 404s. Neither exposes a stable first-party ISO to resolve. Revisit when either ships stably. |

## Mirrors

The default is a first-party endpoint. Six sources are marked `mirror: true`. Five cannot
honour a first-party endpoint at all:

- **EndeavourOS** publishes no first-party download host at all.
- **Batocera**'s official host serves **no checksum**; only the o2switch mirror
  co-locates the `.md5`. This trades the host preference for the integrity
  requirement — a checksum from a mirror beats no checksum from the origin.
- **OPNsense** has no first-party download autoindex; the release mirrors carry one.
- **Mint** and **Arch** are mirror-distributed by design.

The sixth, **Debian**, is the one that *has* a first-party endpoint but where it is not the
reliable choice. `cdimage.debian.org` is a CNAME to a single three-host cluster (accum.se, Umeå
University) that read-times-out on *any* file in bursts — 35 such timeouts failed the 2026-07-16
refresh. Its ISO index points at `mirrors.edge.kernel.org` instead, the Linux Foundation's
geo-routed edge and a full `debian-cd` mirror. It carries `mirror: true` like the other five,
but for availability rather than necessity. Trust is unchanged: `SHA512SUMS.sign` is Debian's
detached GPG signature, verified whichever mirror serves the bytes.
