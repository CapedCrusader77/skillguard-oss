"""Markdown summary for pull request comments and CI job summaries.

File names and messages come from the scanned project. In a pull request that
means they come from whoever opened it, so every value is neutralized before it
is placed in Markdown that a maintainer will read.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from skillguard.models.report import Report

COMMENT_MARKER = "<!-- skillguard-report -->"
# GitHub rejects comment bodies above 65,536 characters.
MAX_ROWS = 50

_VERDICT_ICONS = {"SAFE": "✅", "REVIEW RECOMMENDED": "🔍", "HIGH RISK": "⚠️", "DANGEROUS": "❌"}
_SEVERITY_ICONS = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}
_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def escape_text(value: Any, limit: int = 300) -> str:
    """Make untrusted text inert inside a Markdown table cell."""
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(value)).strip()
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = re.sub(r"([\\`*_\[\]()!|~#])", r"\\\1", text)
    # A zero-width space stops @mentions from notifying people and bare URLs
    # from being auto-linked, without changing how the text looks.
    return text.replace("@", "@\u200b").replace("://", ":\u200b//")


def code_cell(value: Any, limit: int = 160) -> str:
    """Untrusted text as inline code; backticks and pipes cannot break out."""
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(value)).strip()
    if len(text) > limit:
        text = "…" + text[-(limit - 1):]
    return "`" + (text.replace("`", "'").replace("|", "\\|") or " ") + "`"


def render_markdown(report: dict[str, Any]) -> str:
    """Render a report dictionary (the JSON report format) as Markdown."""
    portfolio = report.get("portfolio_summary") or {}
    summary = report.get("executive_summary") or {}
    trust = report.get("trust_score") or {}
    verdict = str(portfolio.get("verdict") or summary.get("verdict") or "UNKNOWN")
    message = portfolio.get("message") or summary.get("message") or ""
    findings = sorted(
        report.get("findings") or [],
        key=lambda f: (_SEVERITY_ORDER.get(str(f.get("severity", "")).upper(), 4), str(f.get("file", "")), f.get("line", 0)),
    )

    lines = [
        COMMENT_MARKER,
        "## 🛡️ SkillGuard Security Scan Report",
        "",
        f"### {_VERDICT_ICONS.get(verdict, '❔')} Verdict: **{escape_text(verdict)}**",
        f"*{escape_text(message)}*",
        "",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| **Overall Trust Score** | `{portfolio.get('overall_trust_score', trust.get('overall_score', 'n/a'))}/100` |",
        f"| **Overall Risk Score** | `{portfolio.get('overall_risk_score', report.get('score', 'n/a'))}` ({escape_text(portfolio.get('overall_risk_level', report.get('risk', 'n/a')))}) |",
        f"| **Scanned Files** | `{portfolio.get('total_files', 'n/a')}` |",
        "",
    ]

    if not findings:
        lines.append("### ✨ No high or critical security findings")
        return "\n".join(lines) + "\n"

    lines += [
        "### 🚨 Security Findings",
        "",
        "| Severity | Rule | Location | Finding |",
        "| :---: | :--- | :--- | :--- |",
    ]
    for finding in findings[:MAX_ROWS]:
        severity = str(finding.get("severity", "LOW")).upper()
        lines.append(
            f"| {_SEVERITY_ICONS.get(severity, '⚪')} `{severity}` | {code_cell(finding.get('id', ''))} "
            f"| {code_cell(str(finding.get('file', '')) + ':' + str(finding.get('line', '')))} "
            f"| {escape_text(finding.get('message', ''))} |"
        )
    if len(findings) > MAX_ROWS:
        lines += ["", f"_{len(findings) - MAX_ROWS} more findings are in the full report._"]
    return "\n".join(lines) + "\n"


def write_markdown_report(report: Report, output_path: str = "report.md") -> Path:
    path = Path(output_path).resolve()
    path.write_text(render_markdown(report.model_dump(mode="json")), encoding="utf-8")
    return path
