"""Side-by-side comparison of several repositories, as one HTML file."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from skillguard.core.rules import get_rule
from skillguard.models.report import PermissionLevel, RepositoryReport
from skillguard.reports.html_page import (
    asset,
    e,
    footer,
    icon,
    page,
    plural,
    score_class,
    severity_tag,
    topbar,
    verdict_tag,
)

_VERDICT_ORDER = ("DANGEROUS", "HIGH RISK", "REVIEW RECOMMENDED", "SAFE")
_CAPABILITIES = (
    ("command_execution", "Commands"),
    ("network_access", "Network"),
    ("filesystem_access", "Files"),
    ("environment_access", "Secrets"),
)
_TOP_FINDINGS = 5


def write_benchmark_report(
    reports: list[RepositoryReport],
    output_path: str = "benchmark_report.html",
    *,
    failed: Sequence[tuple[str, str]] = (),
) -> Path:
    path = Path(output_path).resolve()
    path.write_text(render_benchmark_report(reports, failed), encoding="utf-8")
    return path


def render_benchmark_report(reports: list[RepositoryReport], failed: Sequence[tuple[str, str]] = ()) -> str:
    ordered = sorted(reports, key=lambda r: (_rank(r.verdict), r.trust_score.overall_score, r.name))
    average = round(sum(r.trust_score.overall_score for r in reports) / len(reports)) if reports else 0
    counts = [(verdict, sum(1 for r in reports if r.verdict == verdict)) for verdict in _VERDICT_ORDER]
    facts = "".join(f"<div><dt>{verdict_tag(verdict)}</dt><dd>{count}</dd></div>" for verdict, count in counts)
    body = [
        topbar("Benchmark"),
        '<main id="content"><div class="wrap"><section class="block"><header>'
        f"<h1 class=\"page-title\">{plural(len(reports), 'repository', 'repositories')} compared</h1>"
        f"<p>Average trust score {average} out of 100</p></header><dl class=\"facts\">{facts}</dl>{_table(ordered)}</section>",
        _failures(failed),
        '<section class="block"><header><h2>Most serious findings</h2><p>Up to five for each repository.</p></header>'
        f"{''.join(_details(r) for r in ordered)}</section></div></main>",
        footer("Scores come from static analysis unless a repository was also run."),
    ]
    return page("SkillGuard benchmark", "\n".join(part for part in body if part), script=asset("report.js"))


def _rank(verdict: str) -> int:
    return _VERDICT_ORDER.index(verdict) if verdict in _VERDICT_ORDER else 2


def _count(report: RepositoryReport, severity: str) -> int:
    return sum(f.occurrences for f in report.findings if f.severity.upper() == severity)


def _table(reports: list[RepositoryReport]) -> str:
    rows = []
    for report in reports:
        score = report.trust_score.overall_score
        abilities = [label for name, label in _CAPABILITIES if getattr(report.permission_footprint, name) != PermissionLevel.NONE]
        reason = report.verdict_reasons[0] if report.verdict_reasons else "Nothing serious found"
        name = e(report.name)
        if report.path.startswith("https://github.com/"):
            name = f'<a href="{e(report.path)}" rel="noreferrer">{name}</a>'
        rows.append(
            f'<tr><td data-value="{e(report.name.lower())}"><strong>{name}</strong><br><span class="muted small">{e(report.project_type)}</span></td>'
            f'<td data-label="Verdict" data-value="{3 - _rank(report.verdict)}">{verdict_tag(report.verdict)}</td>'
            f'<td data-label="Trust" data-value="{score}"><div class="score-cell"><span class="bar"><i class="{score_class(score)}" style="width:{score}%"></i></span>'
            f'<b class="num">{score}/100</b></div></td>'
            f'<td data-label="Critical" class="number">{_count(report, "CRITICAL")}</td>'
            f'<td data-label="High" class="number">{_count(report, "HIGH")}</td>'
            f'<td data-label="Main reason">{e(reason)}<br><span class="muted small">Uses: {e(", ".join(abilities).lower() or "nothing notable")}</span></td></tr>'
        )
    heads = "".join(
        f'<th scope="col"{" class=number" if number else ""}><button type="button">{label}</button></th>'
        for label, number in (("Repository", False), ("Verdict", False), ("Trust score", False), ("Critical", True), ("High", True), ("Main reason", False))
    )
    return (
        f'<div class="table-scroll"><table class="stack" data-sortable><thead><tr>{heads}</tr></thead>'
        f'<tbody>{"".join(rows)}</tbody></table></div>'
    )


def _failures(failed: Sequence[tuple[str, str]]) -> str:
    if not failed:
        return ""
    items = "".join(
        f'<li><span class="tag high">{icon("high")}</span><span>{e(url)}<br><span class="muted">{e(reason)}</span></span></li>' for url, reason in failed
    )
    return (
        f'<section class="block"><header><h2>{plural(len(failed), "repository", "repositories")} not scanned</h2>'
        f"<p>These are not part of the comparison.</p></header><ul class=\"notes\">{items}</ul></section>"
    )


def _details(report: RepositoryReport) -> str:
    findings = report.findings[:_TOP_FINDINGS]
    if not findings:
        return ""
    rows = "".join(
        f'<li>{severity_tag(f.severity)}<div><strong>{e(rule.title if (rule := get_rule(f.id)) else f.message)}</strong>'
        f'<span class="place">{e(f.file)}:{f.line}</span></div></li>'
        for f in findings
    )
    more = len(report.findings) - len(findings)
    rest = f'<p class="muted small">{plural(more, "more finding")}</p>' if more > 0 else ""
    return f'<div class="top-findings"><h3>{e(report.name)}</h3><ul>{rows}</ul>{rest}</div>'
