"""Safe, deterministic file access for untrusted repositories.

Every scanner and analyzer goes through this module so the same three promises
hold everywhere: symlinks never lead outside the repository, oversized files
never stall a scan, and results come back in a stable order.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path

from skillguard.core.repository_discovery import visible_directories

# Large enough for the single-file bundles that MCP servers publish (a 4 MB
# bundle takes about three seconds). Anything beyond is reported as not analyzed
# rather than dropped silently.
MAX_FILE_BYTES = 10 * 1024 * 1024


def is_inside(path: Path, root: Path) -> bool:
    """True when ``path``, after following symlinks, stays within ``root``."""
    try:
        return path.resolve().is_relative_to(root.resolve())
    except (OSError, RuntimeError):
        return False


def iter_files(
    root: Path,
    matches: Callable[[Path], bool],
    *,
    hidden_dirs: Iterable[str] = (),
) -> Iterator[Path]:
    """Yield files below ``root`` accepted by ``matches``, in sorted order.

    Hidden directories are skipped unless named in ``hidden_dirs``. ``root`` may
    also be a single file.
    """
    if root.is_file():
        if matches(root):
            yield root
        return
    allowed_hidden = set(hidden_dirs)
    for directory, subdirectories, names in os.walk(root):
        subdirectories[:] = visible_directories(Path(directory), subdirectories, names, allowed_hidden)
        for name in sorted(names):
            path = Path(directory) / name
            if not matches(path):
                continue
            if path.is_symlink() and not is_inside(path, root):
                continue
            if path.is_file():
                yield path


def relative_path(path: Path, root: Path) -> str:
    """Path for display: relative to the repository, with forward slashes."""
    base = root.parent if root.is_file() else root
    try:
        return path.relative_to(base).as_posix()
    except ValueError:
        return path.as_posix()


def read_text(path: Path, limit: int = MAX_FILE_BYTES) -> str | None:
    """File content, or None when it is unreadable or larger than ``limit``."""
    try:
        if path.stat().st_size > limit:
            return None
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None
