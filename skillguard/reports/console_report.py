"""Terminal rendering of a scan report.

Names, messages, and paths come from the scanned project. They are escaped
before Rich sees them, because text such as ``[/red]`` would otherwise restyle
the output or abort it with a markup error.

Findings are a list, not a table: messages are long, terminals are narrow, and
a five-column table folds both into unreadable slivers.
"""

from __future__ import annotations

from collections.abc import Iterable

from rich.console import Console
from rich.markup import escape
from rich.padding import Padding
from rich.table import Table

from skillguard import __version__
from skillguard.core.rules import CATEGORY_LABELS, severity_rank
from skillguard.models.finding import Finding
from skillguard.models.report import Report, RepositoryReport
from skillguard.models.risk import RiskLevel

_SEVERITY_STYLES = {"CRITICAL": "bold white on red", "HIGH": "bold red", "MEDIUM": "bold yellow", "LOW": "bold green"}
_VERDICT_STYLES = {"DANGEROUS": "bold white on red", "HIGH RISK": "bold red", "REVIEW RECOMMENDED": "bold yellow", "SAFE": "bold green"}
_VERDICT_COLORS = {"DANGEROUS": "red", "HIGH RISK": "red", "REVIEW RECOMMENDED": "yellow", "SAFE": "green"}
_BEHAVIOR_LABELS = (
    ("network_access", "network"),
    ("filesystem_access", "files"),
    ("credential_access", "credentials"),
    ("command_execution", "commands"),
    ("environment_access", "environment variables"),
    ("database_access", "database"),
    ("email_access", "email"),
    ("browser_automation", "browser"),
)

MAX_FINDINGS = 40
_METER_WIDTH = 24


def severity_style(level: str | RiskLevel) -> str:
    return _SEVERITY_STYLES.get(str(getattr(level, "value", level)).upper(), "white")


def verdict_style(verdict: str) -> str:
    return _VERDICT_STYLES.get(verdict.upper(), "white")


def counted(count: int, noun: str, many: str | None = None) -> str:
    return f"{count:,} {noun if count == 1 else many or noun + 's'}"


def print_header(console: Console, title: str) -> None:
    console.print()
    console.print(f"[bold cyan]SkillGuard[/bold cyan] [dim]{__version__}[/dim]  {escape(title)}", soft_wrap=True, highlight=False)


def print_discovery(console: Console, projects: list[str], files: int, languages: dict[str, int]) -> None:
    present = ", ".join(f"{count} {language}" for language, count in languages.items() if count)
    console.print(
        f"[dim]{counted(len(projects), 'project')}{f' ({escape(projects[0])})' if len(projects) == 1 else ''}, {counted(files, 'source file')}{f' ({present})' if present else ''}[/dim]",
        highlight=False,
    )


def print_report(console: Console, report: Report, *, ai: bool = False) -> None:
    """Print a complete report, most important information first."""
    from skillguard.engine import aggregate_findings

    if report.portfolio_summary is None:
        return
    several = len(report.repositories) > 1
    console.print()
    _print_verdict(console, report)
    if several:
        _print_projects(console, report.repositories)

    remaining = MAX_FINDINGS
    explained = None
    for repository in report.repositories:
        serious = sorted(aggregate_findings(repository.findings), key=lambda f: severity_rank(f.severity))
        medium = _one_per_rule(f for f in repository.observations if f.severity.upper() == "MEDIUM")
        if several and not (serious or medium or repository.runtime_verification or _worth_telling(repository)):
            continue
        if several:
            style = _VERDICT_COLORS.get(repository.verdict, "white")
            _heading(console, f"{escape(repository.name)}  [{style} not bold]{escape(repository.verdict.capitalize())}[/]")
        elif serious:
            _heading(console, "Findings")
        _print_findings(console, serious[:remaining])
        if len(serious) > remaining:
            console.print(f"  [dim]{len(serious) - remaining} more are in the saved report.[/dim]")
        remaining = max(0, remaining - len(serious))
        explained = explained or (serious[0].id if serious else None)
        _print_medium(console, medium, several)
        _print_claims(console, repository, several, ai)
        _print_runtime(console, repository, several)
    _print_coverage(console, report)
    if explained:
        console.print(f"[dim]What a rule means and how to fix it:[/dim] skillguard explain {explained}", highlight=False)
        console.print()


# ------------------------------------------------------------------------ verdict


def _print_verdict(console: Console, report: Report) -> None:
    summary = report.portfolio_summary
    only = report.repositories[0] if len(report.repositories) == 1 else None
    style = verdict_style(summary.verdict)
    if only is None:
        # The verdict follows the weakest project, so the meter does too.
        score = summary.deciding_trust_score
        caption = f"lowest trust [bold]{score}[/bold], average {summary.overall_trust_score}"
    else:
        score = summary.overall_trust_score
        caption = f"trust [bold]{score}[/bold] of 100"
    console.print(f"[{style}] {escape(summary.verdict)} [/]  {_meter(console, score, summary.verdict)}  {caption}", highlight=False)
    console.print()
    if only is None:
        console.print(Padding(escape(summary.message), (0, 2), expand=False), highlight=False)
    elif only.verdict_reasons:
        for reason in only.verdict_reasons:
            _item(console, escape(reason))
    else:
        console.print(Padding("No high or critical findings.", (0, 2), expand=False), highlight=False)
    console.print()


def _meter(console: Console, score: int, verdict: str) -> str:
    mark, rest = ("#", "-") if console.options.ascii_only else ("━", "─")
    filled = round(score * _METER_WIDTH / 100)
    color = _VERDICT_COLORS.get(verdict, "white")
    return f"[{color}]{mark * filled}[/][bright_black]{rest * (_METER_WIDTH - filled)}[/]"


def _print_projects(console: Console, repositories: list[RepositoryReport]) -> None:
    table = Table(box=None, padding=(0, 3, 0, 0), pad_edge=False, header_style="dim")
    table.add_column("Project", overflow="fold", style="bold")
    table.add_column("Verdict", no_wrap=True)
    for heading in ("Trust", "Critical", "High"):
        table.add_column(heading, justify="right", no_wrap=True)
    for repository in repositories:
        severities = [finding.severity.upper() for finding in repository.findings]
        color = _VERDICT_COLORS.get(repository.verdict, "white")
        table.add_row(
            escape(repository.name),
            f"[{color}]{escape(repository.verdict.capitalize())}[/]",
            str(repository.trust_score.overall_score),
            *(str(count) if (count := severities.count(name)) else "[dim]0[/dim]" for name in ("CRITICAL", "HIGH")),
        )
    console.print(Padding(table, (0, 2), expand=False))
    console.print()


# ----------------------------------------------------------------------- findings


def _heading(console: Console, markup: str) -> None:
    console.print(f"[bold]{markup}[/bold]", highlight=False)
    console.print()


def _item(console: Console, markup: str, bullet: str = "•", indent: int = 2) -> None:
    """A list item whose wrapped lines stay aligned with its first one."""
    grid = Table.grid(padding=(0, 1))
    grid.add_column(no_wrap=True)
    grid.add_column(overflow="fold")
    grid.add_row(f"[dim]{'-' if console.options.ascii_only else bullet}[/dim]", markup)
    console.print(Padding(grid, (0, 0, 0, indent), expand=False), highlight=False)


def _print_findings(console: Console, findings: list[Finding]) -> None:
    for finding in findings:
        style = severity_style(finding.severity)
        unsure = "" if finding.confidence.upper() == "HIGH" else f"  [dim]{finding.confidence.lower()} confidence[/dim]"
        badge = f"[{style}] {finding.severity.upper():<8} [/]"
        console.print(f"  {badge}  [cyan]{finding.id}[/cyan]  {escape(f'{finding.file}:{finding.line}')}{unsure}", highlight=False, soft_wrap=True)
        console.print(Padding(escape(finding.message), (0, 0, 0, 14), expand=False), highlight=False)
    if findings:
        console.print()


def _one_per_rule(findings: Iterable[Finding]) -> list[tuple[Finding, int]]:
    by_rule: dict[str, list[Finding]] = {}
    for finding in findings:
        by_rule.setdefault(finding.id, []).append(finding)
    return [(items[0], len(items)) for _, items in sorted(by_rule.items(), key=lambda item: (item[1][0].category, item[0]))]


def _print_medium(console: Console, medium: list[tuple[Finding, int]], several: bool) -> None:
    if not medium:
        return
    if several:
        console.print("  [yellow]Worth a look[/yellow] [dim](medium)[/dim]", highlight=False)
    else:
        _heading(console, "Worth a look [dim not bold](medium)[/]")
    for finding, count in medium[:12]:
        more = f" and {count - 1} more" if count > 1 else ""
        category = CATEGORY_LABELS.get(finding.category, finding.category)
        _item(console, f"[cyan]{finding.id}[/cyan] {escape(finding.message)} [dim]({escape(category)}, {escape(finding.file)}:{finding.line}{more})[/dim]")
    if len(medium) > 12:
        console.print(f"    [dim]{len(medium) - 12} more rules are in the saved report.[/dim]")
    console.print()


# ------------------------------------------------------------- claims and runtime


def _facts(console: Console, title: str, rows: list[tuple[str, str]], several: bool) -> None:
    if several:
        console.print(f"  [bold]{title}[/bold]", highlight=False)
    else:
        _heading(console, title)
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="dim", no_wrap=True)
    grid.add_column(overflow="fold")
    for label, value in rows:
        grid.add_row(label, value)
    console.print(Padding(grid, (0, 0, 0, 2), expand=False), highlight=False)
    console.print()


def _worth_telling(repository: RepositoryReport) -> bool:
    evaluation = repository.evaluation_report
    return bool(evaluation and (evaluation.mismatches or evaluation.ai_verdict))


def _print_claims(console: Console, repository: RepositoryReport, several: bool, ai: bool) -> None:
    evaluation = repository.evaluation_report
    if evaluation is None or (several and not _worth_telling(repository)):
        return
    observed = [label for name, label in _BEHAVIOR_LABELS if getattr(evaluation.observed_behavior, name)]
    undeclared = [item.removeprefix("Undeclared ") for item in evaluation.mismatches]
    if evaluation.undocumented_variables:
        undeclared = [f"{item} ({', '.join(evaluation.undocumented_variables[:5])})" if "credential" in item else item for item in undeclared]
    score = evaluation.trust_score
    color = "green" if score >= 80 else "yellow" if score >= 50 else "red"
    rows = [
        ("Description", escape(evaluation.claimed_purpose)),
        ("Code uses", ", ".join(observed) or "nothing that needs permission"),
        ("Not mentioned", f"[yellow]{escape(', '.join(undeclared))}[/]" if undeclared else "nothing"),
        ("Match", f"[{color}]{score} of 100[/]  {escape(evaluation.verdict)}"),
    ]
    if ai and evaluation.ai_assessment is not None:
        remarks = "\n".join(escape(item) for item in evaluation.ai_assessment) or "No remarks."
        rows += [
            ("AI review", f"{escape(evaluation.ai_verdict or 'REVIEW REQUIRED')}, trust impact {evaluation.ai_trust_impact}"),
            ("", remarks),
            ("", "[dim]An AI opinion can make the verdict stricter, never more lenient.[/dim]"),
        ]
    _facts(console, "What it says and what it does", rows, several)


def _print_runtime(console: Console, repository: RepositoryReport, several: bool) -> None:
    verification = repository.runtime_verification
    if verification is None:
        return
    runtime = verification.runtime_profile
    if verification.verification_available:
        rows = [
            ("Result", f"[bold]{verification.verification_score}[/bold] of 100"),
            ("Observed", ", ".join((
                counted(sum(1 for tool in runtime.tools if tool.called), "tool") + " used",
                counted(len(runtime.files_touched), "file"),
                counted(len(runtime.network_connections), "connection"),
                counted(len(runtime.subprocesses), "program"),
            ))),
        ]
    else:
        rows = [("Result", f"[yellow]no result[/yellow], {escape(runtime.error or runtime.status)}")]
    messages = [item.message for item in verification.findings]
    if verification.verification_available:
        shown = [f"[yellow]{escape(message)}[/yellow]" for message in messages[:20]] or ["[green]nothing beyond its description[/green]"]
        rows += [("Unexpected" if index == 0 else "", text) for index, text in enumerate(shown)]
        if len(messages) > 20:
            rows.append(("", f"[dim]and {len(messages) - 20} more[/dim]"))
    _facts(console, "One run in the sandbox", rows, several)


# ----------------------------------------------------------------------- coverage


def _print_coverage(console: Console, report: Report) -> None:
    """Say what was not looked at; an empty findings list means little without it."""
    notes: list[str] = []
    suppressed = sum(r.suppressed for r in report.repositories)
    if suppressed:
        notes.append(f"{counted(suppressed, 'finding')} accepted by the baseline")
    for repository in report.repositories:
        coverage = repository.coverage
        if coverage is None:
            continue
        prefix = f"{escape(repository.name)}: " if len(report.repositories) > 1 else ""
        for directory in coverage.skipped_directories[:5]:
            notes.append(f"{prefix}{escape(directory.path)}/, which looks like build output ({counted(directory.source_files, 'source file')})")
        for check in coverage.failed_checks[:5]:
            notes.append(f"{prefix}[red]a check that did not finish:[/red] {escape(check)}")
    if any(r.coverage and not r.coverage.full_analysis for r in report.repositories):
        notes.append("Secrets, dependencies, containers, and workflows. Add --full to include them")
    if notes:
        _heading(console, "Not covered")
        for note in notes:
            _item(console, note)
        console.print()
