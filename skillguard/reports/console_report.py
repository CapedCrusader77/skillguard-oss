"""Terminal rendering of a scan report.

Names, messages, and paths come from the scanned project. They are escaped
before Rich sees them, because text such as ``[/red]`` would otherwise restyle
the output or abort it with a markup error.
"""

from __future__ import annotations

from rich import box
from rich.align import Align
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from skillguard.core.rules import CATEGORY_LABELS, severity_rank
from skillguard.models.report import Report, RepositoryReport
from skillguard.models.risk import RiskLevel

_SEVERITY_STYLES = {"CRITICAL": "bold white on red", "HIGH": "bold red", "MEDIUM": "bold yellow", "LOW": "bold green"}
_VERDICT_STYLES = {"DANGEROUS": "bold white on red", "HIGH RISK": "bold red", "REVIEW RECOMMENDED": "bold yellow", "SAFE": "bold green"}
_VERDICT_BORDERS = {"DANGEROUS": "red", "HIGH RISK": "red", "REVIEW RECOMMENDED": "yellow", "SAFE": "green"}
_CONFIDENCE_STYLES = {"HIGH": "bold red", "MEDIUM": "bold yellow"}

MAX_TABLE_ROWS = 40


def severity_style(level: str | RiskLevel) -> str:
    return _SEVERITY_STYLES.get(str(getattr(level, "value", level)).upper(), "white")


def verdict_style(verdict: str) -> str:
    return _VERDICT_STYLES.get(verdict.upper(), "white")


def print_header(console: Console, title: str, subtitle: str) -> None:
    console.print()
    console.print(Panel(Align.center(f"[bold cyan]{title}[/bold cyan]\n[italic dim]{subtitle}[/italic dim]"), border_style="cyan", box=box.ROUNDED))
    console.print()


def print_report(console: Console, report: Report, *, ai: bool = False) -> None:
    """Print a complete report, most important information first."""
    from skillguard.engine import aggregate_findings

    _print_summary(console, report)
    if len(report.repositories) > 1:
        _print_rankings(console, report)
    _print_findings(console, [(r.name, f) for r in report.repositories for f in aggregate_findings(r.findings)])
    _print_observations(console, report)
    for repository in report.repositories:
        _print_evaluation(console, repository, ai)
    for repository in report.repositories:
        _print_runtime(console, repository)
    _print_coverage(console, report)


def _print_summary(console: Console, report: Report) -> None:
    summary = report.portfolio_summary
    if summary is None:
        return
    style = verdict_style(summary.verdict)
    lines = [
        f"Verdict: [{style}] {escape(summary.verdict)} [/{style}]",
        f"Message: [italic]{escape(summary.message)}[/italic]",
        "",
    ]
    if len(report.repositories) == 1:
        only = report.repositories[0]
        lines.append(f"Repository: [bold]{escape(only.name)}[/bold] ({only.project_type})")
        if only.verdict_reasons:
            lines += ["", "Why:", *(f"  • {escape(reason)}" for reason in only.verdict_reasons), ""]
    lines += [
        f"Total Repositories: [bold cyan]{summary.total_repositories}[/bold cyan]",
        f"Total Source Files: [bold cyan]{summary.total_files}[/bold cyan]",
        f"Overall Trust Score: [bold]{summary.overall_trust_score}/100[/bold]",
        f"Overall Risk Score: [bold]{summary.overall_risk_score}[/bold] ({summary.overall_risk_level.value})",
    ]
    console.print(Panel("\n".join(lines), title="Portfolio Summary", border_style=_VERDICT_BORDERS.get(summary.verdict, "white"), box=box.ROUNDED, expand=False))
    console.print()


def _print_rankings(console: Console, report: Report) -> None:
    console.print("[bold cyan]Repository Rankings (Highest Risk First):[/bold cyan]")
    table = Table(box=box.ROUNDED, border_style="dim")
    table.add_column("Repository", style="bold white")
    table.add_column("Verdict", justify="center")
    table.add_column("Project Type", style="cyan")
    table.add_column("Trust Score", justify="center", style="bold")
    table.add_column("Risk Score", justify="center", style="bold")
    table.add_column("Risk Level", justify="center")
    for repository in report.repositories:
        verdict, risk = verdict_style(repository.verdict), severity_style(repository.risk)
        table.add_row(
            escape(repository.name),
            f"[{verdict}] {escape(repository.verdict)} [/{verdict}]",
            repository.project_type,
            f"{repository.trust_score.overall_score}/100",
            str(repository.score),
            f"[{risk}] {repository.risk.value} [/{risk}]",
        )
    console.print(table)
    console.print()


def _print_findings(console: Console, findings: list) -> None:
    if not findings:
        console.print(Panel("[bold green]No security issues or dangerous patterns detected across any repository![/]", border_style="green", box=box.ROUNDED))
        console.print()
        return
    console.print("[bold red]Top Findings (HIGH/CRITICAL):[/]")
    console.print()
    findings = sorted(findings, key=lambda item: severity_rank(item[1].severity))
    several = len({name for name, _ in findings}) > 1
    table = Table(box=box.ROUNDED, border_style="dim")
    if several:
        table.add_column("Repository", style="bold white")
    table.add_column("Severity", justify="center")
    table.add_column("Rule", style="cyan", no_wrap=True)
    table.add_column("Location", style="green", overflow="fold")
    table.add_column("Finding")
    for name, finding in findings[:MAX_TABLE_ROWS]:
        style = severity_style(finding.severity)
        confidence = "" if finding.confidence == "HIGH" else f" [dim]({finding.confidence.lower()} confidence)[/dim]"
        row = [f"[{style}]{finding.severity}[/{style}]", finding.id, escape(f"{finding.file}:{finding.line}"), escape(finding.message) + confidence]
        table.add_row(*([escape(name)] if several else []), *row)
    console.print(table)
    if len(findings) > MAX_TABLE_ROWS:
        console.print(f"[dim]{len(findings) - MAX_TABLE_ROWS} more findings are in the saved report.[/dim]")
    console.print("[dim]Run 'skillguard explain RULE' for what a rule means and how to fix it.[/dim]")
    console.print()


def _print_observations(console: Console, report: Report) -> None:
    medium = [(r, f) for r in report.repositories for f in r.observations if f.severity.upper() == "MEDIUM"]
    if not medium:
        return
    by_rule: dict[str, list] = {}
    for _, finding in medium:
        by_rule.setdefault(finding.id, []).append(finding)
    console.print("[bold yellow]Worth a look (MEDIUM, no effect on the risk score):[/]")
    for rule_id, items in sorted(by_rule.items(), key=lambda item: (item[1][0].category, item[0]))[:12]:
        first = items[0]
        more = f" [dim]and {len(items) - 1} more[/dim]" if len(items) > 1 else ""
        category = CATEGORY_LABELS.get(first.category, first.category)
        console.print(f"  [cyan]{rule_id}[/cyan] {escape(first.message)} [dim]({category}, {escape(first.file)}:{first.line})[/dim]{more}")
    console.print()


def _print_evaluation(console: Console, repository: RepositoryReport, ai: bool) -> None:
    evaluation = repository.evaluation_report
    if evaluation is None:
        return
    observed = evaluation.observed_behavior
    capabilities = [label for label, active in (
        ("Network Access", observed.network_access),
        ("Filesystem Access", observed.filesystem_access),
        ("Credential Access", observed.credential_access),
        ("Command Execution", observed.command_execution),
        ("Environment Access", observed.environment_access),
        ("Database Access", observed.database_access),
        ("Email Access", observed.email_access),
        ("Browser Automation", observed.browser_automation),
    ) if active]
    score = evaluation.trust_score
    style = "bold green" if score >= 80 else "bold yellow" if score >= 50 else "bold red"
    categories = ", ".join(category.value for category in evaluation.claimed_categories)
    warnings = "\n".join(f"  ⚠️ {escape(item)}" for item in evaluation.mismatches) or "  ✓ None"
    lines = [
        "Claimed Purpose:",
        f"  [bold cyan]{escape(evaluation.claimed_purpose)}[/bold cyan] ({categories})",
        "",
        "Observed Behavior:",
        *([f"  ✓ {label}" for label in capabilities] or ["  ✓ None"]),
        "",
        "Warnings:",
        warnings,
        "",
        f"Verdict: [{style}]{escape(evaluation.verdict)} ({score}/100)[/{style}]",
    ]
    console.print(Panel("\n".join(lines), title=f"[bold]Claim vs Behavior Evaluation: {escape(repository.name)}[/bold]", border_style="cyan", box=box.ROUNDED))
    console.print()

    if ai and evaluation.ai_assessment is not None:
        console.print("AI Assessment:")
        for item in evaluation.ai_assessment or ["No issues detected by AI."]:
            console.print(f"  {escape(item)}")
        console.print(f"Trust Impact: {evaluation.ai_trust_impact}")
        console.print(f"Verdict: {escape(evaluation.ai_verdict or 'REVIEW REQUIRED')}")
        console.print("[dim]An AI opinion can make the overall verdict stricter, never more lenient.[/dim]")
        console.print()


def _print_runtime(console: Console, repository: RepositoryReport) -> None:
    verification = repository.runtime_verification
    if verification is None:
        return
    runtime = verification.runtime_profile
    lines = [f"Status: {runtime.status}"]
    if runtime.error:
        lines.append(f"Reason: {escape(runtime.error)}")
    if verification.verification_available:
        lines += [
            f"Files touched: {len(runtime.files_touched)}",
            f"Network connections: {len(runtime.network_connections)}",
            f"Subprocesses: {len(runtime.subprocesses)}",
            f"Trust delta: {verification.trust_delta}",
            f"Verification score: {verification.verification_score}/100",
        ]
    else:
        lines.append("Verification score: none, because the tool did not complete a run")
    lines += ["", "Findings:"]
    lines += [f"  ⚠️ {escape(item.message)}" for item in verification.findings[:20]] or ["  ✓ None"]
    if len(verification.findings) > 20:
        lines.append(f"  … and {len(verification.findings) - 20} more")
    console.print(Panel("\n".join(lines), title=f"[bold]Claim vs Runtime Verification: {escape(repository.name)}[/bold]", border_style="magenta", box=box.ROUNDED))
    console.print()


def _print_coverage(console: Console, report: Report) -> None:
    """Say what was not looked at; an empty findings list means little without it."""
    notes: list[str] = []
    suppressed = sum(r.suppressed for r in report.repositories)
    if suppressed:
        notes.append(f"{suppressed} finding(s) accepted by the baseline are not shown")
    for repository in report.repositories:
        coverage = repository.coverage
        if coverage is None:
            continue
        prefix = f"{escape(repository.name)}: " if len(report.repositories) > 1 else ""
        for directory in coverage.skipped_directories[:5]:
            notes.append(f"{prefix}{escape(directory.path)}/ was skipped ({directory.source_files} source files, treated as build output)")
        for check in coverage.failed_checks[:5]:
            notes.append(f"{prefix}[red]check did not finish:[/red] {escape(check)}")
    if any(r.coverage and not r.coverage.full_analysis for r in report.repositories):
        notes.append("secrets, dependencies, containers, and workflows were not checked; add --full")
    if notes:
        console.print("[bold]Not covered by this scan:[/bold]")
        for note in notes:
            console.print(f"  • {note}")
        console.print()
