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


def _count(value: int, noun: str) -> str:
    return f"{value} {noun}" + ("" if value == 1 else "s")


def _projects(repositories: list[dict[str, Any]]) -> list[str]:
    lines = ["| Project | Verdict | Trust | Critical | High |", "| :--- | :--- | ---: | ---: | ---: |"]
    for repository in repositories[:MAX_ROWS]:
        verdict = str(repository.get("verdict", ""))
        severities = [str(f.get("severity", "")).upper() for f in repository.get("findings") or []]
        lines.append(
            f"| {code_cell(repository.get('name', ''))} | {_VERDICT_ICONS.get(verdict, '❔')} {escape_text(verdict.capitalize())} "
            f"| {escape_text((repository.get('trust_score') or {}).get('overall_score', 'n/a'))} "
            f"| {severities.count('CRITICAL')} | {severities.count('HIGH')} |"
        )
    return [*lines, ""]


def _advice(findings: list[dict[str, Any]], rules: dict[str, Any]) -> list[str]:
    """What to do about each rule that fired, folded away until asked for."""
    known = [(rule_id, rules[rule_id]) for rule_id in dict.fromkeys(str(f.get("id", "")) for f in findings) if rule_id in rules]
    if not known:
        return []
    lines = ["", "<details><summary>How to fix these</summary>", ""]
    lines += [f"- **{escape_text(rule_id)}** {escape_text(rule.get('title', ''))}. {escape_text(rule.get('remediation', ''), 600)}" for rule_id, rule in known[:MAX_ROWS]]
    return [*lines, "", "</details>"]


def render_markdown(report: dict[str, Any]) -> str:
    """Render a report dictionary (the JSON report format) as Markdown."""
    portfolio = report.get("portfolio_summary") or {}
    summary = report.get("executive_summary") or {}
    metadata = report.get("metadata") or {}
    repositories = report.get("repositories") or []
    several = len(repositories) > 1
    verdict = str(portfolio.get("verdict") or summary.get("verdict") or "UNKNOWN")
    trust = portfolio.get("overall_trust_score", (report.get("trust_score") or {}).get("overall_score", "n/a"))

    findings = [
        # The same file name can exist in several projects.
        {**f, "file": f"{repository['relative_root']}/{f.get('file', '')}" if several and repository.get("relative_root") else f.get("file", "")}
        for repository in repositories for f in repository.get("findings") or []
    ] or list(report.get("findings") or [])
    findings.sort(key=lambda f: (_SEVERITY_ORDER.get(str(f.get("severity", "")).upper(), 4), str(f.get("file", "")), f.get("line", 0)))

    lines = [COMMENT_MARKER, f"## {_VERDICT_ICONS.get(verdict, '❔')} SkillGuard: {escape_text(verdict.capitalize())}", ""]
    if several:
        lines += [escape_text(portfolio.get("message") or summary.get("message") or ""), "", *_projects(repositories)]
    else:
        lines += [f"Trust score **{escape_text(trust)}** of 100.", ""]
        reasons = [reason for repository in repositories for reason in repository.get("verdict_reasons") or []]
        lines += [*(f"- {escape_text(reason)}" for reason in reasons[:10]), *([""] if reasons else [])]

    if findings:
        lines += [
            f"### {_count(len(findings), 'high or critical finding')}",
            "",
            "| Severity | Rule | Location | Finding |",
            "| :--- | :--- | :--- | :--- |",
        ]
        for finding in findings[:MAX_ROWS]:
            severity = str(finding.get("severity", "LOW")).upper()
            lines.append(
                f"| {_SEVERITY_ICONS.get(severity, '⚪')} {escape_text(severity.capitalize())} | {code_cell(finding.get('id', ''))} "
                f"| {code_cell(str(finding.get('file', '')) + ':' + str(finding.get('line', '')))} "
                f"| {escape_text(finding.get('message', ''))} |"
            )
        if len(findings) > MAX_ROWS:
            lines += ["", f"_{len(findings) - MAX_ROWS} more findings are in the full report._"]
        lines += _advice(findings[:MAX_ROWS], report.get("rules") or {})
    else:
        lines.append("No high or critical findings.")

    files = portfolio.get("total_files")
    if isinstance(files, int):
        lines += ["", f"<sub>{_count(files, 'source file')} scanned with SkillGuard {escape_text(metadata.get('tool_version', ''))}</sub>"]
    return "\n".join(lines) + "\n"


def write_markdown_report(report: Report, output_path: str = "report.md") -> Path:
    path = Path(output_path).resolve()
    path.write_text(render_markdown(report.model_dump(mode="json")), encoding="utf-8")
    return path
