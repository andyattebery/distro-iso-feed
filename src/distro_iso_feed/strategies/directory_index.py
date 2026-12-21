"""Autoindex-backed sources: the largest family.

Five capabilities §7 never mentions, all forced by real upstreams:

* a **version-dir listing** (FreeBSD, Leap, Batocera, Ubuntu, Mint)
* an **announced release** instead (`version_page`, Parrot): the release the project's own
  download page links, because the newest version dir can be a staged, unannounced one
* a **templated `sums`** -- FreeBSD's is ``CHECKSUM.SHA256-FreeBSD-{version}-RELEASE-amd64``
* **torrent-only artifacts** -- Kali's `live` images are in its signed `SHA256SUMS`
  but 404 as direct downloads; the index offers only the `.torrent`
* a **download link on another host** (`download_url`, Clonezilla): the listing host holds only the
  current release, with its checksums and signature, and the other keeps the ISO after that
"""

from __future__ import annotations

import re
from urllib.parse import urljoin

from .. import escalate
from ..client import Client
from ..listers import Candidate, autoindex, page_index, version_dir
from ..models import Release
from ..select import (
    by_channel,
    excluding,
    is_prerelease,
    matching,
    reject_prereleases,
    version_key,
)
from ..tokens import from_filename
from .base import Strategy
from .build import build_release, choose_artifact
from .integrity import _expand, fetch_integrity
from .torrent import resolve_torrent_only

# What counts as a release's artifact when deciding whether a dir was really skipped. Deliberately
# not `.torrent`: Kali's torrent-only variants look past dirs of those without anything being wrong.
_ARTIFACT = re.compile(r"\.(?:iso|img)(?:\.(?:gz|xz|bz2|zip|zst))?$", re.IGNORECASE)


class DirectoryIndex(Strategy):
    name = "directory_index"

    def _index_url(self, params: dict, client: Client) -> tuple[str, str]:
        """Resolve ``(index_url, version)``, probing version dirs when configured."""
        if page := params.get("version_page"):
            return self._announced_index(page, params, client)
        parent = params.get("version_dir")
        if not parent:
            return params["index"], params.get("version", "")

        url, version, _ = self._walk_versions(parent, params, client)
        return url, version

    def _walk_versions(
        self, parent: str, params: dict, client: Client
    ) -> tuple[str, str, list[tuple[str, list[str]]]]:
        """The ``(index_url, version)`` to use, plus each newer dir passed over, with its names."""
        versions = version_dir(client, parent, params.get("version_dir_match", r"^\d+(\.\d+)*$"))
        if channel := params.get("channel"):
            versions = by_channel(versions, channel)
        if not versions:
            return "", "", []

        # Highest dir that actually contains a *matching* artifact, not merely the highest
        # number. A dir with content but nothing matching `match` is usually a release-candidate
        # dir -- OPNsense ships `26.7/` holding only `-26.7.r1-` files while 26.7 is in RC --
        # and passing it falls through to the newest stable dir (26.1.6). When it is not, that
        # is what `skipped_releases` reports.
        template = params.get("index", "{version}/")
        match = params.get("match")
        passed: list[tuple[str, list[str]]] = []
        for version in sorted(versions, key=version_key, reverse=True):
            url = urljoin(parent, template.format(version=version))
            mark = len(client.trace)
            names = [c.name for c in autoindex(client, url)]
            if not names:
                # A 4xx only. A dir that answers 200 and lists nothing has nothing published yet,
                # as FreeBSD's `15.2/` did while a BETA reached the CDN, so nothing was skipped.
                if any(isinstance(o, int) and 400 <= o < 500 for _, o in client.trace[mark:]):
                    passed.append((version, []))
                continue
            if match and not matching(names, match):
                passed.append((version, names))
                continue
            return url, version, passed
        return "", "", passed

    def skipped_releases(self, params: dict, client: Client) -> list[str]:
        """Newer version dirs this variant fell back past, so the feed went stale without a word.

        Two shapes. A dir that 404s, unless it is expected to: Ubuntu's `27.04/` holds only
        milestones while `27.04/release/` 404s for weeks. And a dir with real artifacts, none
        of them ours: a rename, or an edition dropped from that release. An RC-only dir is not that,
        so `ignore` must cover a marker `is_prerelease` cannot, as OPNsense's does. Telling the two
        apart costs a fetch, so it lives here and not in the walk the refresh runs.
        """
        parent = params.get("version_dir")
        if not parent or params.get("version_page"):
            return []
        _, version, passed = self._walk_versions(parent, params, client)
        if not version:
            return []  # nothing resolved at all, which `UNRESOLVABLE` reports
        return [
            name
            for name, listed in passed
            if (
                self._real_artifacts(listed, params)
                if listed
                else not self._expected_gap(urljoin(parent, f"{name}/"), client)
            )
        ]

    def _real_artifacts(self, names: list[str], params: dict) -> list[str]:
        artifacts = [name for name in names if _ARTIFACT.search(name)]
        return reject_prereleases(excluding(artifacts, params.get("ignore", ())))

    def _expected_gap(self, url: str, client: Client) -> bool:
        """Does this version dir hold only milestones, or fail to answer at all? A dir that timed
        out shows nothing either way, and a sick mirror is stale, not wrong."""
        mark = len(client.trace)
        children = [
            c.name
            for c in autoindex(client, url)
            if c.url and c.url.startswith(url) and c.url.endswith("/")
        ]
        outcomes = [o for _, o in client.trace[mark:]]
        if escalate.classify_outcomes(outcomes) == escalate.TRANSIENT:
            return True
        return bool(children) and all(is_prerelease(name) for name in children)

    def _announced_index(self, page: str, params: dict, client: Client) -> tuple[str, str]:
        """The directory of the newest release a product page links: the release the project has
        *announced*, which the newest version dir need not be. Parrot staged 7.4 in `iso/7.4/` with
        an unsigned, md5-only hashes file while its download page still offered 7.3, and a
        `version_dir` listing published the staged release.

        Reuses `listers.page_index`. The page may link one edition only (Parrot links just its
        Security ISO), which is enough: that ISO's directory holds every edition, and each variant
        then selects its own there exactly as from a plain `index`. The link's *own* directory is
        used, so the dir name never has to equal the filename's version token. Unlike
        `version_dir` there is no fall-back to an older, unlinked dir -- a release the page doesn't
        offer is not announced.
        """
        pattern = params["version_pattern"]
        dirs: dict[str, str] = {}  # the dir of each linked release -> its version token
        for link in page_index(client, page):
            if link.url and (token := from_filename(link.name, pattern)):
                dirs.setdefault(link.url.rsplit("/", 1)[0] + "/", token)
        match = params.get("match")
        for url, _ in sorted(dirs.items(), key=lambda d: version_key(d[1]), reverse=True):
            names = [c.name for c in autoindex(client, url)]
            if names and (not match or matching(names, match)):
                return url, url.rstrip("/").rsplit("/", 1)[-1]
        return "", ""

    def candidates(self, distro: str, params: dict, client: Client) -> list[Candidate]:
        index, _ = self._index_url(params, client)
        return autoindex(client, index) if index else []

    def arch_tokens(self, params: dict, client: Client) -> list[str]:
        """Enumerate a variant's arch tokens for discovery. Two shapes:

        * `{token}` in `index` (a **path segment**, Debian `current/{token}/iso-cd/`, RHEL
          `{version}/isos/{token}/`): resolve `{version}` first if a `version_dir` is set, then list
          the dir that holds the arch subdirs. Non-arch dirs (`source/`) survive here but fail the
          resolve in arch-verify.
        * `{token}` in `match` only (a **filename token**, Void/Leap/Kali in one flat dir): resolve
          the index and capture the arch from each filename. The match-aware `_index_url` needs a
          real regex, so `{token}` becomes a capture group before resolving, not left literal.
        """
        index = params.get("index", "")
        if "{token}" in index:
            resolved = index
            parent = params.get("version_dir")
            if parent and "{version}" in index:
                vmatch = params.get("version_dir_match", r"^\d+(\.\d+)*$")
                versions = version_dir(client, parent, vmatch)
                if not versions:
                    return []
                newest = max(versions, key=version_key)
                resolved = urljoin(parent, index.replace("{version}", newest))
            return version_dir(client, resolved.split("{token}", 1)[0], r"^[a-z0-9_]+$")

        match = params.get("match", "")
        if "{token}" in match:
            capture = match.replace("{token}", "([a-z0-9_]+)")
            idx, _ = self._index_url({**params, "match": capture}, client)
            if not idx:
                return []
            rx = re.compile(capture)
            ignore = [re.compile(p) for p in params.get("ignore", ())]
            toks = {
                m.group(1)
                for c in autoindex(client, idx)
                if not any(r.search(c.name) for r in ignore) and (m := rx.search(c.name))
            }
            return sorted(toks)

        return []

    def resolve(self, distro: str, variant: str, params: dict, client: Client) -> Release | None:
        index, version_dirname = self._index_url(params, client)
        if not index:
            return None

        names = [c.name for c in autoindex(client, index)]
        filename = choose_artifact(names, params)
        if not filename:
            return None

        # `filename` here is a `.torrent`; the ISO it names is not in this index.
        if params.get("torrent_only"):
            return resolve_torrent_only(
                client,
                distro=distro,
                variant=variant,
                params=params,
                torrent_url=urljoin(index, filename),
                base=index,
                version_dirname=version_dirname,
            )

        version = (
            from_filename(filename, params["version_pattern"])
            if params.get("version_pattern")
            else version_dirname
        )
        if not version:
            return None

        download_url = urljoin(index, filename)
        if template := params.get("download_url"):
            # Another host, so the listing has not shown that the file is there: ask. None keeps the
            # old entry, whose link still works, and the trace says whether the link was dead or the
            # host was sick. Before the checksum fetch, never after: `run_refresh._missing_proof`
            # reads a resolve's last fetch as the checksum file.
            download_url = _expand(template, filename=filename, version=version)
            if not client.serves(download_url):
                return None

        # `sums` templating usually wants the version-DIR name (FreeBSD's
        # `CHECKSUM.SHA256-FreeBSD-{version}-RELEASE-amd64`). OPNsense inverts this: the
        # `26.7/` dir holds `OPNsense-26.7.r1-…`, so its checksums file is named from the
        # FILENAME token, not the dir. `sums_from_filename` opts into that.
        sums_version = version if params.get("sums_from_filename") else (version_dirname or version)
        checksum, algo, signature_url = fetch_integrity(
            client,
            base=index,
            filename=filename,
            version=sums_version,
            sums=params.get("sums"),
            sig=params.get("sig"),
        )

        return build_release(
            distro,
            variant,
            version,
            filename=filename,
            download_url=download_url,
            params=params,
            checksum=checksum,
            checksum_algo=algo,
            signature_url=signature_url,
        )
