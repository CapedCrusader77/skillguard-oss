"""SARIF 2.1.0 output, for GitHub code scanning and other security dashboards."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import quote

from skillguard import __version__
from skillguard.core.rules import RULES
from skillguard.models.finding import Finding
from skillguard.models.report import Report

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/CapedCrusader77/skillguard-oss"

_LEVELS = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
# GitHub ranks alerts by this 0-10 number, not by the SARIF level.
_SECURITY_SEVERITY = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5", "LOW": "2.0"}
_PRECISION = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}


def build_sarif(report: Report) -> dict[str, Any]:
    """Convert a report. LOW findings only describe capabilities and are left out."""
    results: list[dict[str, Any]] = []
    used: list[str] = []
    inside = _folder_in_checkout(report.metadata.target if report.metadata else "")
    for repository in report.repositories:
        prefix = inside + (f"{repository.relative_root}/" if repository.relative_root else "")
        for finding in (*repository.findings, *repository.observations):
            if finding.severity.upper() == "LOW":
                continue
            if finding.id not in used:
                used.append(finding.id)
            results.append(_result(finding, prefix, used.index(finding.id)))
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "SkillGuard",
                "version": __version__,
                "semanticVersion": __version__,
                "informationUri": INFORMATION_URI,
                "rules": [_rule(rule_id) for rule_id in used],
            }},
            "automationDetails": {"id": "skillguard/"},
            "columnKind": "utf16CodeUnits",
            "results": results,
        }],
    }


def _folder_in_checkout(target: str) -> str:
    """"skills/" when a subfolder of a Git checkout was scanned.

    GitHub reads the addresses in a report from the root of the repository.
    """
    try:
        scanned = Path(target).resolve() if target and "://" not in target else None
        if scanned is None or not scanned.exists():
            return ""
        folder = scanned.parent if scanned.is_file() else scanned
        root = next((parent for parent in (folder, *folder.parents) if (parent / ".git").exists()), None)
    except OSError:
        return ""
    return "" if root is None or root == folder else f"{folder.relative_to(root).as_posix()}/"


def _rule(rule_id: str) -> dict[str, Any]:
    rule = RULES.get(rule_id)
    if rule is None:
        return {"id": rule_id}
    tags = ["security", rule.category_label]
    if rule.cwe:
        tags.append(f"external/cwe/{rule.cwe.lower()}")
    return {
        "id": rule.id,
        "name": "".join(word.capitalize() for word in rule.title.replace(".", " ").replace("_", " ").split() if word.isalnum()),
        "shortDescription": {"text": rule.title},
        "fullDescription": {"text": rule.description},
        "help": {
            "text": f"{rule.description}\n\nHow to fix: {rule.remediation}",
            "markdown": f"{rule.description}\n\n**How to fix:** {rule.remediation}",
        },
        "defaultConfiguration": {"level": _LEVELS[rule.severity]},
        "properties": {"tags": tags, "security-severity": _SECURITY_SEVERITY[rule.severity]},
    }


def _result(finding: Finding, prefix: str, rule_index: int) -> dict[str, Any]:
    region: dict[str, Any] = {"startLine": max(1, finding.line)}
    if finding.snippet:
        region["snippet"] = {"text": finding.snippet}
    severity = finding.severity.upper()
    result: dict[str, Any] = {
        "ruleId": finding.id,
        "ruleIndex": rule_index,
        "level": _LEVELS.get(severity, "warning"),
        "message": {"text": finding.message},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": quote(prefix + finding.file), "uriBaseId": "%SRCROOT%"},
            "region": region,
        }}],
        "properties": {
            "security-severity": _SECURITY_SEVERITY.get(severity, "5.5"),
            "precision": _PRECISION.get(finding.confidence.upper(), "medium"),
        },
    }
    if finding.fingerprint:
        result["partialFingerprints"] = {"skillguard/v1": finding.fingerprint}
    return result


def write_sarif_report(report: Report, output_path: str = "report.sarif") -> Path:
    path = Path(output_path).resolve()
    path.write_text(json.dumps(build_sarif(report), indent=2), encoding="utf-8")
    return path
