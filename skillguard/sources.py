"""Turn what a user typed (a path or a GitHub URL) into a directory to scan."""

from __future__ import annotations

import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator

from skillguard.core.github_scanner import (
    GitHubScannerError,
    cleanup_repository,
    clone_repository,
    is_github_url,
    parse_github_url,
)
from skillguard.engine import ScanError


@dataclass(frozen=True)
class Source:
    path: Path
    name: str | None = None

    @property
    def is_remote(self) -> bool:
        return self.name is not None


@contextmanager
def open_source(target: str, on_clone: Callable[[], None] = lambda: None) -> Iterator[Source]:
    """Yield a local directory, cloning and cleaning up as needed.

    Raises :class:`ScanError` with a message for the user when that fails.
    """
    if not is_github_url(target):
        if target.startswith(("http://", "https://", "git@", "ssh://")):
            raise ScanError(f"Only GitHub repository URLs can be scanned: {target}")
        path = Path(target).expanduser().resolve()
        if not path.exists():
            raise ScanError(f"Path does not exist: {target}")
        yield Source(path)
        return

    # The name must not contain "skillguard", which marks a self-scan.
    directory = tempfile.mkdtemp(prefix="sg_clone_")
    try:
        try:
            name = parse_github_url(target).name
            on_clone()
            cloned = clone_repository(target, directory)
        except GitHubScannerError as error:
            raise ScanError(str(error)) from error
        yield Source(cloned, name)
    finally:
        cleanup_repository(directory)
