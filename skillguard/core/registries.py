"""Download published packages from npm and PyPI, without installing them.

Scanning the published package rather than its repository matters: what people
install is the package, and the two can differ.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from skillguard import __version__
from skillguard.models.report import PackageInfo

TIMEOUT_SECONDS = 60
MAX_DOWNLOAD_BYTES = 200 * 1024 * 1024
_NPM_NAME = r"(?:@[a-z0-9~-][a-z0-9._~-]*/)?[a-zA-Z0-9~-][a-zA-Z0-9._~-]*"
_PYPI_NAME = r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
_VERSION = r"[A-Za-z0-9][A-Za-z0-9.+!_-]*"

_FORMS = (
    ("npm", re.compile(rf"^npm:(?P<name>{_NPM_NAME})(?:@(?P<version>{_VERSION}))?$")),
    ("npm", re.compile(rf"^https?://(?:www\.)?npmjs\.com/package/(?P<name>{_NPM_NAME})(?:/v/(?P<version>{_VERSION}))?/?$")),
    ("pypi", re.compile(rf"^pypi:(?P<name>{_PYPI_NAME})(?:(?:==|@)(?P<version>{_VERSION}))?$")),
    ("pypi", re.compile(rf"^https?://(?:www\.)?pypi\.org/project/(?P<name>{_PYPI_NAME})(?:/(?P<version>{_VERSION}))?/?$")),
)


class RegistryError(ValueError):
    """The package could not be found, downloaded, or verified."""


@dataclass(frozen=True)
class PackageSpec:
    registry: str
    name: str
    version: str | None = None


def parse_package(target: str) -> PackageSpec | None:
    """Recognize ``npm:name@1.2``, ``pypi:name==1.2`` and registry page URLs."""
    for registry, pattern in _FORMS:
        match = pattern.match(target.strip())
        if match:
            return PackageSpec(registry, match["name"], match["version"])
    return None


def download(spec: PackageSpec, directory: Path) -> tuple[Path, PackageInfo]:
    """Fetch the package archive and verify it against the registry's checksum."""
    return _download_npm(spec, directory) if spec.registry == "npm" else _download_pypi(spec, directory)


def _get(url: str, limit: int, accept: str = "*/*") -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": f"skillguard/{__version__}", "Accept": accept})
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise RegistryError(f"The download is larger than {limit // 1024 // 1024} MB.")
    return data


def _metadata(url: str, spec: PackageSpec) -> dict[str, Any]:
    label = f"{spec.registry} package '{spec.name}'"
    try:
        data = json.loads(_get(url, 60 * 1024 * 1024, "application/json"))
    except urllib.error.HTTPError as error:
        if error.code == 404:
            raise RegistryError(f"There is no {label}" + (f" with version {spec.version}" if spec.version else "") + ".") from error
        raise RegistryError(f"The registry answered with status {error.code} for {label}.") from error
    except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
        raise RegistryError(f"The registry could not be reached: {getattr(error, 'reason', error)}") from error
    except ValueError as error:
        raise RegistryError(f"The registry sent an unreadable answer for {label}.") from error
    if not isinstance(data, dict):
        raise RegistryError(f"The registry sent an unreadable answer for {label}.")
    return data


def _archive(url: str) -> bytes:
    if not url.startswith("https://"):
        raise RegistryError("The registry offered a download without encryption.")
    try:
        return _get(url, MAX_DOWNLOAD_BYTES)
    except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
        raise RegistryError(f"The package could not be downloaded: {getattr(error, 'reason', error)}") from error


def _date(value: object) -> str:
    """Registry timestamps as a plain date; empty when missing or malformed."""
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).date().isoformat()
    except ValueError:
        return ""


def _download_npm(spec: PackageSpec, directory: Path) -> tuple[Path, PackageInfo]:
    data = _metadata(f"https://registry.npmjs.org/{urllib.parse.quote(spec.name, safe='@')}", spec)
    versions = data.get("versions") if isinstance(data.get("versions"), dict) else {}
    tags = data.get("dist-tags") if isinstance(data.get("dist-tags"), dict) else {}
    wanted = spec.version or "latest"
    version = tags.get(wanted, wanted)
    chosen = versions.get(version)
    if not isinstance(chosen, dict):
        raise RegistryError(f"There is no version '{wanted}' of the npm package '{spec.name}'.")

    dist = chosen.get("dist") or {}
    content = _archive(str(dist.get("tarball", "")))
    _verify_npm(content, dist)
    path = directory / "package.tgz"
    path.write_bytes(content)

    times = data.get("time") if isinstance(data.get("time"), dict) else {}
    repository = chosen.get("repository")
    scripts = chosen.get("scripts") if isinstance(chosen.get("scripts"), dict) else {}
    return path, PackageInfo(
        registry="npm",
        name=spec.name,
        version=str(version),
        published=_date(times.get(version)),
        first_published=_date(times.get("created")),
        releases=len(versions),
        maintainers=len(data.get("maintainers") or []),
        deprecated=str(chosen.get("deprecated") or "")[:300],
        repository=str((repository or {}).get("url", "") if isinstance(repository, dict) else repository or "")[:300],
        has_install_script=any(name in scripts for name in ("preinstall", "install", "postinstall")),
        attested=bool(dist.get("attestations")),
    )


def _verify_npm(content: bytes, dist: dict[str, Any]) -> None:
    integrity = str(dist.get("integrity") or "")
    for item in integrity.split():
        algorithm, _, expected = item.partition("-")
        if algorithm in {"sha512", "sha384", "sha256"}:
            actual = base64.b64encode(hashlib.new(algorithm, content).digest()).decode()
            if hmac.compare_digest(actual, expected.partition("?")[0]):
                return
            raise RegistryError("The download does not match the checksum published by the registry.")
    # Packages from before 2017 only have a SHA-1 checksum.
    if not hmac.compare_digest(hashlib.sha1(content, usedforsecurity=False).hexdigest(), str(dist.get("shasum") or "")):
        raise RegistryError("The download does not match the checksum published by the registry.")


def _download_pypi(spec: PackageSpec, directory: Path) -> tuple[Path, PackageInfo]:
    name = urllib.parse.quote(spec.name, safe="")
    history = _metadata(f"https://pypi.org/pypi/{name}/json", spec)
    data = _metadata(f"https://pypi.org/pypi/{name}/{urllib.parse.quote(spec.version, safe='')}/json", spec) if spec.version else history
    info = data.get("info") or {}
    files = [item for item in data.get("urls") or [] if isinstance(item, dict)]
    chosen = _choose_pypi_file(files)
    if chosen is None:
        raise RegistryError(f"The PyPI package '{spec.name}' {info.get('version', '')} has no downloadable file.")

    content = _archive(str(chosen.get("url", "")))
    expected = str((chosen.get("digests") or {}).get("sha256", ""))
    if not hmac.compare_digest(hashlib.sha256(content).hexdigest(), expected):
        raise RegistryError("The download does not match the checksum published by the registry.")
    filename = re.sub(r"[^\w.+-]", "_", str(chosen.get("filename") or "package.whl"))
    path = directory / filename
    path.write_bytes(content)

    releases = history.get("releases") if isinstance(history.get("releases"), dict) else {}
    uploads = sorted(filter(None, (_date(item.get("upload_time_iso_8601")) for entries in releases.values() for item in entries or [] if isinstance(item, dict))))
    links = info.get("project_urls") or {}
    repository = next((url for url in links.values() if "github.com" in str(url) or "gitlab.com" in str(url)), info.get("home_page") or "")
    return path, PackageInfo(
        registry="pypi",
        name=str(info.get("name") or spec.name),
        version=str(info.get("version") or ""),
        published=_date(chosen.get("upload_time_iso_8601")),
        first_published=uploads[0] if uploads else "",
        releases=len(releases),
        deprecated=str(info.get("yanked_reason") or "This release was withdrawn by its author.")[:300] if info.get("yanked") else "",
        repository=str(repository)[:300],
    )


def _choose_pypi_file(files: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The file pip would most likely install: a pure wheel, any wheel, then source."""
    def rank(item: dict[str, Any]) -> int:
        filename = str(item.get("filename", ""))
        if filename.endswith("-none-any.whl"):
            return 0
        if filename.endswith(".whl"):
            return 1 if "manylinux" in filename and "x86_64" in filename else 2
        return 3 if filename.endswith((".tar.gz", ".zip")) else 9

    usable = [item for item in files if rank(item) < 9]
    return min(usable, key=rank) if usable else None
