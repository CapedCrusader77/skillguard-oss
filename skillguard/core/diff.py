"""Compare two reports of the same project."""

from __future__ import annotations

from dataclasses import dataclass, field

from skillguard.core.rules import severity_rank
from skillguard.models.finding import Finding
from skillguard.models.report import PermissionLevel, Report

_LEVELS = (PermissionLevel.NONE, PermissionLevel.LOW, PermissionLevel.MEDIUM, PermissionLevel.HIGH)
_CAPABILITY_LABELS = {
    "network_access": "network access",
    "filesystem_access": "file access",
    "environment_access": "secrets and environment variables",
    "database_access": "database access",
    "browser_automation": "browser control",
    "command_execution": "running other programs",
    "container_management": "container setup",
    "git_operations": "CI workflows",
}


@dataclass
class ReportDiff:
    trust_before: int
    trust_after: int
    verdict_before: str
    verdict_after: str
    added: list[Finding] = field(default_factory=list)
    resolved: list[Finding] = field(default_factory=list)
    unchanged: int = 0
    gained_capabilities: list[str] = field(default_factory=list)
    lost_capabilities: list[str] = field(default_factory=list)

    @property
    def trust_change(self) -> int:
        return self.trust_after - self.trust_before

    @property
    def is_empty(self) -> bool:
        return not (self.added or self.resolved or self.gained_capabilities or self.lost_capabilities or self.trust_change)


def _index(report: Report) -> dict[str, Finding]:
    findings = [f for r in report.repositories for f in (*r.findings, *r.observations)]
    return {f.fingerprint or f.compute_fingerprint(): f for f in findings}


def compare_reports(before: Report, after: Report) -> ReportDiff:
    """What changed between two scans, by finding and by capability."""
    old, new = _index(before), _index(after)
    gained, lost = [], []
    for name, label in _CAPABILITY_LABELS.items():
        first = _LEVELS.index(getattr(before.permission_footprint, name))
        second = _LEVELS.index(getattr(after.permission_footprint, name))
        if second > first:
            gained.append(label)
        elif second < first:
            lost.append(label)

    def ordered(findings: list[Finding]) -> list[Finding]:
        return sorted(findings, key=lambda f: (severity_rank(f.severity), f.file, f.line))

    return ReportDiff(
        trust_before=before.portfolio_summary.deciding_trust_score,
        trust_after=after.portfolio_summary.deciding_trust_score,
        verdict_before=before.portfolio_summary.verdict,
        verdict_after=after.portfolio_summary.verdict,
        added=ordered([f for key, f in new.items() if key not in old]),
        resolved=ordered([f for key, f in old.items() if key not in new]),
        unchanged=len(old.keys() & new.keys()),
        gained_capabilities=gained,
        lost_capabilities=lost,
    )
