"""Name what no scanner looked at, so that it cannot count as safe."""

from __future__ import annotations

import json
from pathlib import Path

from skillguard.core.files import MAX_FILE_BYTES, iter_files, read_text, relative_path
from skillguard.core.repository_discovery import BUILD_DIRS, IGNORE_DIRS, SUPPORTED_EXTENSIONS, declared_entries
from skillguard.models.finding import Finding, make_finding

_NO_SCANNER = {".ps1", ".psm1", ".bat", ".cmd"}
# Files that analyzers read. Source files report their own size.
_ANALYZED = {".md", ".mdx", ".mdc", ".txt", ".rst", ".json", ".jsonc", ".yaml", ".yml", ".toml", ".prompt", ".xml", ".gradle"}
_ANALYZED_NAMES = {"dockerfile", ".env", "gemfile", "makefile", "setup.cfg", ".cursorrules", ".windsurfrules"}


def unread_files(root: Path) -> list[Finding]:
    """COV001 findings for a project folder or a single file."""

    def missed(path: Path) -> bool:
        suffix, name = path.suffix.lower(), path.name.lower()
        if suffix in _NO_SCANNER:
            return True
        if suffix in SUPPORTED_EXTENSIONS or not (suffix in _ANALYZED or name in _ANALYZED_NAMES):
            return False
        try:
            return path.stat().st_size > MAX_FILE_BYTES
        except OSError:
            return False

    findings = []
    for path in iter_files(root, missed, hidden_dirs={".github"}):
        shown = relative_path(path, root)
        if path.suffix.lower() in _NO_SCANNER:
            findings.append(make_finding("COV001", shown, 1, "SkillGuard cannot read this kind of script"))
        else:
            findings.append(make_finding("COV001", shown, 1, f"File is too large to analyze ({path.stat().st_size / 1024 / 1024:.1f} MB)"))
    return findings + _skipped_entries(root)


def _skipped_entries(root: Path) -> list[Finding]:
    """Code that a package.json starts from a folder that is not scanned."""
    manifest = root / "package.json"
    if not manifest.is_file():
        return []
    try:
        data = json.loads(read_text(manifest) or "")
        entries = declared_entries(data)
    except (ValueError, AttributeError, RecursionError):
        return []
    return [
        make_finding("COV001", "package.json", 1, f"package.json starts code in a folder that was not scanned: {entry[:120]}")
        for entry in entries
        if set(entry.split("/")[:-1]) & (IGNORE_DIRS - BUILD_DIRS)
    ][:3]
