"""Turn what a user typed into a directory to scan.

Accepts a folder, a file, an archive, a GitHub URL, or a published package.
"""

from __future__ import annotations

import tempfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from skillguard.core.archives import ArchiveError, extract, is_archive
from skillguard.core.github_scanner import (
    GitHubScannerError,
    cleanup_repository,
    clone_repository,
    is_github_url,
    parse_github_url,
)
from skillguard.core.registries import RegistryError, download, parse_package
from skillguard.engine import ScanError
from skillguard.models.report import PackageInfo


@dataclass(frozen=True)
class Source:
    """A local directory, plus where it came from when it is a temporary copy."""

    path: Path
    name: str | None = None
    origin: str = ""
    package: PackageInfo | None = None

    @property
    def is_temporary(self) -> bool:
        return self.name is not None


def is_remote(target: str) -> bool:
    return is_github_url(target) or parse_package(target) is not None


@contextmanager
def open_source(target: str, on_fetch: Callable[[], None] = lambda: None) -> Iterator[Source]:
    """Yield a local directory, downloading and cleaning up as needed.

    Raises :class:`ScanError` with a message for the user when that fails.
    """
    package = parse_package(target)
    if not package and not is_github_url(target):
        if "://" in target or target.startswith("git@"):
            raise ScanError(f"Only GitHub, npm, and PyPI addresses can be scanned: {target}")
        if target.startswith(("npm:", "pypi:")):
            raise ScanError(f"Not a valid package name: {target}")
        path = Path(target).expanduser().resolve()
        if not path.exists():
            raise ScanError(f"Path does not exist: {target}")
        if not (path.is_file() and is_archive(path)):
            yield Source(path)
            return

    # The name must not contain "skillguard", which marks a self-scan.
    directory = tempfile.mkdtemp(prefix="sg_source_")
    try:
        try:
            source = _fetch(target, Path(directory), on_fetch)
        except (GitHubScannerError, RegistryError, ArchiveError) as error:
            raise ScanError(str(error)) from error
        yield source
    finally:
        cleanup_repository(directory)


def _fetch(target: str, directory: Path, on_fetch: Callable[[], None]) -> Source:
    package = parse_package(target)
    if package:
        on_fetch()
        archive, info = download(package, directory)
        return Source(extract(archive, directory / "content"), info.name, info.registry, info)
    if is_github_url(target):
        name = parse_github_url(target).name
        on_fetch()
        return Source(clone_repository(target, str(directory)), name, "GitHub")
    archive = Path(target).expanduser().resolve()
    return Source(extract(archive, directory / "content"), archive.name, "archive")
