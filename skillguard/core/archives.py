"""Unpack archives from untrusted sources without trusting their contents.

Limits apply to what is written, not to what the archive claims, so a small file
that expands without end is stopped as well.
"""

from __future__ import annotations

import tarfile
import zipfile
from pathlib import Path, PurePosixPath
from typing import IO

MAX_TOTAL_BYTES = 500 * 1024 * 1024
MAX_FILES = 50_000
_CHUNK = 1024 * 1024

ZIP_SUFFIXES = (".zip", ".whl", ".skill", ".mcpb", ".dxt", ".vsix")
TAR_SUFFIXES = (".tgz", ".tar.gz", ".tar", ".tar.bz2", ".tar.xz")


class ArchiveError(ValueError):
    """The archive is damaged, unsupported, or not safe to unpack."""


def is_archive(path: Path) -> bool:
    return path.name.lower().endswith(ZIP_SUFFIXES + TAR_SUFFIXES)


def extract(archive: Path, destination: Path) -> Path:
    """Unpack into ``destination`` and return the directory worth scanning."""
    name = archive.name.lower()
    try:
        if name.endswith(ZIP_SUFFIXES):
            _extract_zip(archive, destination)
        elif name.endswith(TAR_SUFFIXES):
            _extract_tar(archive, destination)
        else:
            raise ArchiveError(f"Unsupported archive type: {archive.name}")
    except (zipfile.BadZipFile, tarfile.TarError, EOFError, OSError, RuntimeError, NotImplementedError) as error:
        raise ArchiveError(f"{archive.name} could not be unpacked: {error}") from error
    return _content_root(destination)


class _Budget:
    def __init__(self) -> None:
        self.bytes = 0
        self.files = 0

    def add_file(self) -> None:
        self.files += 1
        if self.files > MAX_FILES:
            raise ArchiveError(f"The archive has more than {MAX_FILES:,} files.")

    def copy(self, source: IO[bytes], target: Path) -> None:
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("wb") as handle:
            while chunk := source.read(_CHUNK):
                self.bytes += len(chunk)
                if self.bytes > MAX_TOTAL_BYTES:
                    raise ArchiveError(f"The archive expands to more than {MAX_TOTAL_BYTES // 1024 // 1024} MB.")
                handle.write(chunk)


def _safe_target(name: str, destination: Path) -> Path | None:
    """Where a member goes, or None for the archive root itself."""
    path = PurePosixPath(name.replace("\\", "/"))
    parts = [part for part in path.parts if part not in {".", "/"}]
    if path.is_absolute() or ".." in parts or any(":" in part or "\0" in part for part in parts):
        raise ArchiveError(f"The archive tries to write outside its folder: {name!r}")
    return destination.joinpath(*parts) if parts else None


def _extract_zip(archive: Path, destination: Path) -> None:
    budget = _Budget()
    with zipfile.ZipFile(archive) as source:
        for member in source.infolist():
            target = _safe_target(member.filename, destination)
            # The upper 16 bits hold the Unix mode; 0xA000 marks a symlink.
            if target is None or member.is_dir() or (member.external_attr >> 16) & 0xF000 == 0xA000:
                continue
            budget.add_file()
            with source.open(member) as content:
                budget.copy(content, target)


def _extract_tar(archive: Path, destination: Path) -> None:
    budget = _Budget()
    with tarfile.open(archive, "r:*") as source:
        for member in source:
            target = _safe_target(member.name, destination)
            # Links and devices have no place in a source package.
            if target is None or not member.isfile():
                continue
            budget.add_file()
            content = source.extractfile(member)
            if content is not None:
                budget.copy(content, target)


def _content_root(destination: Path) -> Path:
    """Step into the single wrapper folder that most archives have."""
    entries = list(destination.iterdir()) if destination.exists() else []
    if not entries:
        raise ArchiveError("The archive is empty.")
    return entries[0] if len(entries) == 1 and entries[0].is_dir() else destination
