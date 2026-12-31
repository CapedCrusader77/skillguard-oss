"""Scan history on disk: one JSON report per scan, readable only by the user."""

from __future__ import annotations

import os
import re
import secrets
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from skillguard.models.report import Report

# Milliseconds keep the order of scans that finish within the same second.
_ID = re.compile(r"^\d{8}T\d{9}-[0-9a-f]{8}$")


def default_directory() -> Path:
    configured = os.environ.get("SKILLGUARD_HOME")
    if configured:
        return Path(configured).expanduser()
    base = os.environ.get("XDG_DATA_HOME")
    return (Path(base) if base else Path.home() / ".local" / "share") / "skillguard"


@dataclass(frozen=True)
class ScanEntry:
    """The part of a report that the history list needs."""

    id: str
    target: str
    created: datetime
    verdict: str
    trust: int
    critical: int
    high: int
    repositories: int
    full: bool
    runtime: bool
    audit: bool = False


class ScanStore:
    def __init__(self, directory: Path | None = None):
        self.directory = (directory or default_directory()) / "scans"
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._lock = threading.Lock()
        self._entries: dict[str, ScanEntry] = {}
        for path in sorted(self.directory.glob("*.json")):
            if _ID.match(path.stem):
                report = self._read(path)
                if report:
                    self._entries[path.stem] = _summarize(path.stem, report)

    @staticmethod
    def _read(path: Path) -> Report | None:
        try:
            return Report.model_validate_json(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None  # damaged, or written by an incompatible version

    def save(self, report: Report) -> str:
        scan_id = f"{datetime.now(UTC):%Y%m%dT%H%M%S%f}"[:-3] + f"-{secrets.token_hex(4)}"
        path = self.directory / f"{scan_id}.json"
        # Reports quote source code, so other users must not be able to read them.
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(report.model_dump_json())
        with self._lock:
            self._entries[scan_id] = _summarize(scan_id, report)
        return scan_id

    def load(self, scan_id: str) -> Report | None:
        if not _ID.match(scan_id):
            return None
        return self._read(self.directory / f"{scan_id}.json")

    def delete(self, scan_id: str) -> bool:
        with self._lock:
            if self._entries.pop(scan_id, None) is None:
                return False
        (self.directory / f"{scan_id}.json").unlink(missing_ok=True)
        return True

    def entries(self) -> list[ScanEntry]:
        """All scans, newest first."""
        with self._lock:
            return sorted(self._entries.values(), key=lambda entry: entry.id, reverse=True)

    def previous(self, scan_id: str) -> ScanEntry | None:
        """The scan of the same target, with the same options, before this one."""
        current = self._entries.get(scan_id)
        if current is None:
            return None
        return next((
            entry for entry in self.entries()
            if entry.id < scan_id and entry.target == current.target and (entry.full, entry.runtime) == (current.full, current.runtime)
        ), None)


def _summarize(scan_id: str, report: Report) -> ScanEntry:
    created = datetime.strptime(scan_id.partition("-")[0], "%Y%m%dT%H%M%S%f").replace(tzinfo=UTC)
    return ScanEntry(
        id=scan_id,
        target=report.metadata.target if report.metadata else "",
        created=created,
        verdict=report.portfolio_summary.verdict if report.portfolio_summary else report.executive_summary.verdict,
        trust=report.portfolio_summary.deciding_trust_score if report.portfolio_summary else 0,
        critical=sum(1 for f in report.findings if f.severity.upper() == "CRITICAL"),
        high=sum(1 for f in report.findings if f.severity.upper() == "HIGH"),
        repositories=len(report.repositories),
        full=any(r.coverage and r.coverage.full_analysis for r in report.repositories),
        runtime=any(r.runtime_verification for r in report.repositories),
        audit=bool(report.metadata and report.metadata.kind == "audit"),
    )
