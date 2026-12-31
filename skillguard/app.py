"""Command-line interface. Scanning itself lives in :mod:`skillguard.engine`."""

import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

import typer
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich import box

from skillguard import __version__
from skillguard.analysis.benchmark_runtime import run_runtime_benchmark
from skillguard.core.baseline import BaselineError, load_baseline, write_baseline
from skillguard.core.config import FAIL_ON_CHOICES, ConfigError, ScanConfig, load_config
from skillguard.core.diff import compare_reports
from skillguard.core.rules import CATEGORY_LABELS, RULES, get_rule, severity_rank
from skillguard.engine import (
    Discovery,
    ScanError,
    ScanEvents,
    ScanOptions,
    aggregate_findings,
    discover,
    max_level,
    scan as run_scan,
    scan_discovered,
)
from skillguard.models.report import Report, RepositoryReport
from skillguard.reports import write_html_report, write_report_json
from skillguard.reports.console_report import print_header, print_report, severity_style, verdict_style
from skillguard.reports.markdown_report import write_markdown_report
from skillguard.reports.sarif_report import write_sarif_report
from skillguard.sources import Source, open_source

__all__ = ["app", "aggregate_findings", "max_level"]

# Initialize Rich console
console = Console()

app = typer.Typer(
    name="skillguard",
    help="SkillGuard: Trust but Verify for AI Agent Skills, MCP Servers, and Plugins.",
    add_completion=False,
    no_args_is_help=True,
)


@app.command()
def version():
    """
    Print the version of SkillGuard.
    """
    console.print(f"[bold cyan]SkillGuard[/bold cyan] version [bold white]{__version__}[/bold white]")


# --------------------------------------------------------------------------- scan


@dataclass
class Outputs:
    """Where to write each report format; None means not requested."""

    json: Optional[str] = None
    html: Optional[str] = None
    sarif: Optional[str] = None
    markdown: Optional[str] = None
    new_baseline: Optional[str] = None
    written: List[str] = field(default_factory=list)

    def write(self, report: Report) -> None:
        targets = (
            ("JSON report", self.json, write_report_json),
            ("HTML report", self.html, lambda r, p: write_html_report(r, r.trust_score, p)),
            ("SARIF report", self.sarif, write_sarif_report),
            ("Markdown report", self.markdown, write_markdown_report),
        )
        for label, path, writer in targets:
            if not path:
                continue
            try:
                self.written.append(f"{label} saved to: {writer(report, path)}")
            except OSError as error:
                # A missing report file could be mistaken for a clean result by
                # whatever reads it next, so this ends the run.
                _fail(f"Could not write the {label}: {error}")
        if self.new_baseline:
            findings = [f for r in report.repositories for f in (*r.findings, *r.observations)]
            count = write_baseline(Path(self.new_baseline), findings)
            self.written.append(f"Baseline with {count} accepted findings saved to: {Path(self.new_baseline).resolve()}")


def _fail(message: str) -> None:
    console.print(f"[bold red]Error:[/] {escape(message)}")
    raise typer.Exit(code=1)


@app.command()
def scan(
    path: str = typer.Argument(..., help="Folder, file, archive, GitHub URL, or package such as npm:some-mcp-server or pypi:some-mcp-server"),
    json_report: bool = typer.Option(False, "--json", help="Generate JSON report", rich_help_panel="Reports"),
    html_report: bool = typer.Option(False, "--html", help="Generate HTML report", rich_help_panel="Reports"),
    full: bool = typer.Option(False, "--full", help="Also check dependencies, secrets, Dockerfiles, and CI workflows"),
    trust: bool = typer.Option(False, "--trust", help="Evaluate claimed purpose vs observed behavior"),
    ai: bool = typer.Option(False, "--ai", help="Use AI to analyze whether observed behavior matches claimed purpose"),
    verify_runtime: bool = typer.Option(
        False, "--verify-runtime",
        help="Run a Python or Node.js tool once in a Linux sandbox and compare what it does with what it says",
    ),
    runtime_timeout: float = typer.Option(10.0, "--runtime-timeout", min=0.1, help="Maximum runtime verification duration in seconds"),
    output: str = typer.Option("report.json", "--output", "-o", help="Path to save the JSON report if generated", rich_help_panel="Reports"),
    html_output: str = typer.Option("report.html", "--html-output", help="Path to save the HTML report if generated", rich_help_panel="Reports"),
    sarif: Optional[str] = typer.Option(None, "--sarif", metavar="PATH", help="Write a SARIF report for GitHub code scanning", rich_help_panel="Reports"),
    markdown: Optional[str] = typer.Option(None, "--markdown", metavar="PATH", help="Write a Markdown summary for pull requests", rich_help_panel="Reports"),
    fail_on: Optional[str] = typer.Option(
        None, "--fail-on", metavar="LEVEL",
        help=f"Exit with code 1 when a finding of this severity exists: {', '.join(FAIL_ON_CHOICES)} [default: dangerous]",
        rich_help_panel="Gates",
    ),
    min_trust: Optional[int] = typer.Option(None, "--min-trust", min=0, max=100, help="Exit with code 1 when the trust score is lower", rich_help_panel="Gates"),
    baseline: Optional[str] = typer.Option(None, "--baseline", metavar="PATH", help="Ignore findings accepted in this baseline file", rich_help_panel="Gates"),
    new_baseline: Optional[str] = typer.Option(None, "--write-baseline", metavar="PATH", help="Accept the current findings into a new baseline file", rich_help_panel="Gates"),
    exclude: Optional[List[str]] = typer.Option(None, "--exclude", metavar="GLOB", help="Skip matching paths; can be repeated"),
    config: Optional[str] = typer.Option(None, "--config", metavar="PATH", help="Read defaults from a TOML file. Never loaded automatically"),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Print only the verdict and the saved files"),
):
    """
    Scan a repository, directory, or source file for security risks.
    """
    try:
        settings = load_config(Path(config)) if config else ScanConfig()
        baseline_path = baseline or settings.baseline
        accepted = load_baseline(Path(baseline_path)) if baseline_path else frozenset()
    except (ConfigError, BaselineError) as error:
        _fail(str(error))
    gate = (fail_on or settings.fail_on).lower()
    if gate not in FAIL_ON_CHOICES:
        _fail(f"--fail-on must be one of: {', '.join(FAIL_ON_CHOICES)}")

    options = ScanOptions(
        full=full or settings.full,
        trust=trust or settings.trust,
        ai=ai,
        verify_runtime=verify_runtime,
        runtime_timeout=runtime_timeout,
        disabled_rules=frozenset(settings.disable_rules),
        exclude=(*settings.exclude, *(exclude or ())),
        baseline=accepted,
    )
    asked_for_file = html_report or sarif or markdown
    outputs = Outputs(
        json=output if json_report or not asked_for_file else None,
        html=html_output if html_report else None,
        sarif=sarif,
        markdown=markdown,
        new_baseline=new_baseline,
    )

    if not quiet:
        print_header(console, "SKILLGUARD", "Trust but Verify for AI Agent Skills, MCP Servers, and Plugins")

    def fetching() -> None:
        if not quiet:
            console.print(f"[bold blue]Downloading [cyan]{escape(path)}[/cyan] into a temporary directory...[/bold blue]")

    try:
        with open_source(path, fetching) as source:
            name = source.name
            origin = source.origin
            report = _run(source, path, options, quiet)
    except ScanError as error:
        _fail(str(error))
    if report is None:
        console.print("[yellow]WARNING: No supported files found to scan.[/yellow]")
        raise typer.Exit(code=0)

    outputs.write(report)
    if quiet:
        summary = report.portfolio_summary
        style = verdict_style(summary.verdict)
        console.print(f"[{style}]{summary.verdict}[/{style}] trust {summary.overall_trust_score}/100, {len(report.findings)} high or critical findings")
    else:
        if name:
            console.print(f"Repository Source:\n{origin}\n\nRepository URL:\n{escape(path)}\n\nRepository Name:\n{escape(name)}\n")
        print_report(console, report, ai=ai)
    for line in outputs.written:
        console.print(escape(line), soft_wrap=True)

    failures = gate_failures(report, gate, min_trust if min_trust is not None else settings.min_trust)
    for failure in failures:
        console.print(f"[bold red]Failed:[/] {failure}")
    raise typer.Exit(code=1 if failures else 0)


def gate_failures(report: Report, fail_on: str, min_trust: Optional[int]) -> List[str]:
    """Reasons this report should fail a build; empty when it passes."""
    failures = []
    summary = report.portfolio_summary
    if fail_on == "dangerous":
        if summary.verdict == "DANGEROUS":
            failures.append("the verdict is DANGEROUS")
    elif fail_on != "never":
        limit = severity_rank(fail_on)
        findings = [f for r in report.repositories for f in (*r.findings, *r.observations)]
        count = sum(1 for f in findings if severity_rank(f.severity) <= limit)
        if count:
            failures.append(f"{count} finding(s) of severity {fail_on.upper()} or above")
    if min_trust is not None and summary.overall_trust_score < min_trust:
        failures.append(f"trust score {summary.overall_trust_score} is below the minimum of {min_trust}")
    return failures


def _run(source: Source, shown: str, options: ScanOptions, quiet: bool) -> Optional[Report]:
    discovery: Discovery = discover(source.path, name=source.name, display_path=shown if source.name else None, exclude=options.exclude)
    if not discovery.targets:
        return None
    if not quiet:
        console.print(f"Found [bold cyan]{len(discovery.targets)}[/bold cyan] repositories")
        console.print(f"Found [bold cyan]{discovery.total_files}[/bold cyan] source files")
        console.print()
        for language, count in discovery.languages.items():
            console.print(f"{language}: [bold]{count}[/bold]")
        console.print()
        kind = "Full Analysis + Runtime Verification" if options.verify_runtime else "Full Analysis" if options.full else "Code AST Analysis"
        console.print(f"[bold blue]Beginning {kind}...[/bold blue]")
        console.print()
    with console.status("[bold blue]Scanning...", spinner="dots") as status:
        events = ScanEvents(
            repository_started=lambda repo, index, total: status.update(f"[bold blue]Scanning repository {index}/{total}: {escape(repo)}..."),
            warning=lambda message: console.print(f"[dim red]{escape(message)}[/]"),
        )
        return scan_discovered(discovery, options, events, target=shown, package=source.package)


@app.command()
def audit(
    packages: bool = typer.Option(False, "--packages", help="Also download and scan the npm and PyPI packages of the configured servers"),
    json_output: Optional[str] = typer.Option(None, "--json", metavar="PATH", help="Write a JSON report"),
    html_output: Optional[str] = typer.Option(None, "--html", metavar="PATH", help="Write an HTML report"),
    home: Optional[str] = typer.Option(None, "--home", metavar="PATH", help="Look in this home directory instead of yours"),
):
    """
    Check the MCP servers and skills already installed on this computer.
    """
    from skillguard.audit import audit as run_audit

    folder = Path(home).expanduser().resolve() if home else Path.home()
    if not folder.is_dir():
        _fail(f"Not a folder: {folder}")
    print_header(console, "SKILLGUARD AUDIT", "Installed MCP servers and skills")
    with console.status("[bold blue]Looking for AI apps...", spinner="dots") as status:
        report, inventory = run_audit(
            folder,
            packages=packages,
            progress=lambda message: status.update(f"[bold blue]{escape(message)}..."),
            warning=lambda message: console.print(f"[yellow]Skipped:[/] {escape(message)}"),
        )
    if report is None:
        console.print("No configured MCP servers or skills were found.")
        return
    # Written first, so that piping the output into a pager cannot lose it.
    outputs = Outputs(json=json_output, html=html_output)
    outputs.write(report)

    if inventory.servers:
        table = Table(box=box.ROUNDED, border_style="dim", title="Configured MCP servers", title_justify="left")
        for heading in ("Server", "App", "Runs"):
            table.add_column(heading, overflow="fold")
        for server in inventory.servers:
            runs = f"{server.package.registry}: {server.package.name} {server.package.version or '(newest version)'}" if server.package else server.remote or "a program on this computer"
            table.add_row(escape(server.name), server.client, escape(runs))
        console.print(table)
        console.print()
    print_report(console, report)
    if not packages and any(server.package for server in inventory.servers):
        console.print("[dim]Only the configuration was checked. Add --packages to also scan the code of these servers.[/dim]")
    for line in outputs.written:
        console.print(escape(line), soft_wrap=True)
    if report.portfolio_summary.verdict == "DANGEROUS":
        raise typer.Exit(code=1)


# -------------------------------------------------------------------------- rules


@app.command()
def rules(
    category: Optional[str] = typer.Option(None, "--category", "-c", help="Show one category, for example 'agent' or 'network'"),
    severity: Optional[str] = typer.Option(None, "--severity", "-s", help="Show one severity, for example 'critical'"),
):
    """
    List every rule SkillGuard checks.
    """
    selected = [
        rule for rule in RULES.values()
        if (not category or category.lower() in f"{rule.category} {rule.category_label}".lower())
        and (not severity or rule.severity == severity.upper())
    ]
    if not selected:
        _fail("No rule matches. Categories: " + ", ".join(sorted(CATEGORY_LABELS.values())))
    table = Table(box=box.ROUNDED, border_style="dim")
    table.add_column("Rule", style="cyan", no_wrap=True)
    table.add_column("Severity", justify="center")
    table.add_column("Category")
    table.add_column("What it finds")
    for rule in selected:
        style = severity_style(rule.severity)
        table.add_row(rule.id, f"[{style}]{rule.severity}[/{style}]", rule.category_label, escape(rule.title))
    console.print(table)
    console.print(f"[dim]{len(selected)} rules. Run 'skillguard explain RULE' for details.[/dim]")


@app.command()
def explain(rule_id: str = typer.Argument(..., help="Rule ID, for example TNT002")):
    """
    Explain a rule: what it finds, why it matters, and how to fix it.
    """
    rule = get_rule(rule_id)
    if rule is None:
        _fail(f"Unknown rule: {rule_id}. Run 'skillguard rules' for the full list.")
    style = severity_style(rule.severity)
    lines = [
        f"[{style}]{rule.severity}[/{style}]  {rule.category_label}" + (f"  [dim]{rule.cwe}[/dim]" if rule.cwe else ""),
        "",
        escape(rule.description),
        "",
        "[bold]How to fix[/bold]",
        escape(rule.remediation),
    ]
    console.print(Panel("\n".join(lines), title=f"[bold]{rule.id}: {escape(rule.title)}[/bold]", border_style="cyan", box=box.ROUNDED))


# ---------------------------------------------------------------------- benchmarks


@app.command("benchmark-runtime")
def benchmark_runtime(
    repos_file: str = typer.Argument(..., help="File containing public GitHub repository URLs, one per line"),
    output: str = typer.Option("benchmark_results.json", "--output", "-o", help="Structured benchmark output path"),
    runtime_timeout: float = typer.Option(10.0, "--runtime-timeout", min=0.1, help="Per-repository runtime limit in seconds"),
):
    """Run claim extraction and fail-closed runtime verification over a URL list."""
    source = Path(repos_file).resolve()
    if not source.exists():
        console.print(f"[bold red]Benchmark input does not exist:[/] {escape(str(source))}")
        raise typer.Exit(code=1)
    urls = source.read_text(encoding="utf-8", errors="ignore").splitlines()
    result_path = run_runtime_benchmark(urls, output, runtime_timeout)
    console.print(f"Benchmark results saved to: {escape(str(result_path))}", soft_wrap=True)


@app.command()
def benchmark(
    repos_file: str = typer.Argument(..., help="File with one GitHub URL or package (npm:name, pypi:name) per line"),
    output: str = typer.Option("benchmark_report.html", "--output", "-o", help="Path to save the HTML benchmark report"),
    full: bool = typer.Option(False, "--full", help="Also check dependencies, secrets, Dockerfiles, and CI workflows"),
):
    """
    Scan multiple repositories listed in a text file and generate a comparison benchmark report.
    """
    from skillguard.reports.benchmark_report import write_benchmark_report

    print_header(console, "SKILLGUARD BENCHMARK", "Multi-Repository Vulnerability and Trust Comparison")
    file_path = Path(repos_file).resolve()
    if not file_path.exists():
        _fail(f"File does not exist: {repos_file}")
    lines = (line.strip() for line in file_path.read_text(encoding="utf-8", errors="ignore").splitlines())
    urls = [line for line in lines if line and not line.startswith("#")]
    if not urls:
        console.print("[yellow]WARNING: No repository URLs found in the file.[/yellow]")
        raise typer.Exit(code=0)
    console.print(f"Found [bold cyan]{len(urls)}[/bold cyan] repositories to benchmark.\n")

    reports: List[RepositoryReport] = []
    failed: List[tuple[str, str]] = []
    for index, url in enumerate(urls, 1):
        console.print(f"[bold blue]\\[{index}/{len(urls)}] Scanning repository:[/] [cyan]{escape(url)}[/cyan]")
        try:
            result = _benchmark_one(url, ScanOptions(full=full))
        except ScanError as error:
            failed.append((url, str(error)))
            console.print(f"  [bold red]Skipped:[/] {escape(str(error))}\n")
            continue
        reports.append(result)
        style = verdict_style(result.verdict)
        console.print(f"  [{style}]{result.verdict}[/{style}] | Trust Score: [bold]{result.trust_score.overall_score}/100[/]\n")

    if not reports:
        _fail("None of the repositories could be scanned.")
    try:
        report_path = write_benchmark_report(reports, output, failed=failed)
    except OSError as error:
        _fail(f"Could not write the benchmark report: {error}")
    if failed:
        console.print(f"[yellow]{len(failed)} of {len(urls)} repositories could not be scanned; the report lists them.[/yellow]")
    console.print("[bold green]Benchmark completed.[/]")
    console.print(f"Report saved to: {escape(str(report_path))}", soft_wrap=True)


def _benchmark_one(url: str, options: ScanOptions) -> RepositoryReport:
    """Clone and scan one URL, combining nested projects into a single row."""
    with open_source(url) as source:
        report = run_scan(source.path, options, name=source.name, target=url, package=source.package)
    root = next((r for r in report.repositories if not r.relative_root), report.repositories[0])
    if len(report.repositories) == 1:
        return root
    return root.model_copy(update={
        "score": report.score,
        "risk": report.risk,
        "trust_score": report.trust_score,
        "permission_footprint": report.permission_footprint,
        "findings": report.findings,
        "observations": [f for r in report.repositories for f in r.observations],
        "verdict": report.executive_summary.verdict,
    })


# ------------------------------------------------------------ comparing and serving


@app.command()
def compare(
    before: str = typer.Argument(..., help="JSON report of the earlier scan"),
    after: str = typer.Argument(..., help="JSON report of the later scan"),
    fail_on_new: bool = typer.Option(False, "--fail-on-new", help="Exit with code 1 when the later scan has new high or critical findings"),
):
    """
    Show what changed between two JSON reports of the same project.
    """
    reports = []
    for path in (before, after):
        try:
            report = Report.model_validate_json(Path(path).read_text(encoding="utf-8"))
        except OSError as error:
            _fail(f"Could not read {path}: {error.strerror or error}")
        except ValueError:
            _fail(f"Not a SkillGuard JSON report: {path}")
        if report.portfolio_summary is None:
            _fail(f"This report is too old to compare: {path}")
        reports.append(report)
    diff = compare_reports(*reports)
    if diff.is_empty:
        console.print("[green]Nothing changed.[/green]")
        return
    for label, value in (("Verdict", f"{diff.verdict_before} -> {diff.verdict_after}"), ("Trust score", f"{diff.trust_before} -> {diff.trust_after} ({diff.trust_change:+d})")):
        console.print(f"{label}: [bold]{value}[/bold]")
    if diff.gained_capabilities:
        console.print(f"[yellow]Now does more:[/yellow] {', '.join(diff.gained_capabilities)}")
    if diff.lost_capabilities:
        console.print(f"[green]Now does less:[/green] {', '.join(diff.lost_capabilities)}")
    for title, sign, findings in (("New", "+", diff.added), ("Resolved", "-", diff.resolved)):
        if findings:
            console.print(f"\n[bold]{title} ({len(findings)})[/bold]")
            for finding in findings:
                style = severity_style(finding.severity)
                console.print(f"  {sign} [{style}]{finding.severity}[/{style}] {finding.id} {escape(finding.message)} [dim]{escape(finding.file)}:{finding.line}[/dim]")
    if fail_on_new and any(severity_rank(f.severity) <= severity_rank("HIGH") for f in diff.added):
        raise typer.Exit(code=1)


@app.command()
def serve(
    port: int = typer.Option(8765, "--port", "-p", min=0, max=65535, help="Port on this computer; 0 picks a free one"),
    open_browser: bool = typer.Option(True, "--open/--no-open", help="Open the dashboard in the default browser"),
):
    """
    Start the local dashboard: scan from the browser and keep a history.
    """
    import webbrowser

    from skillguard.web.server import Dashboard

    try:
        server = Dashboard(port)
    except OSError as error:
        _fail(f"Could not start on port {port}: {error.strerror or error}. Try another one with --port.")
    console.print("[bold cyan]SkillGuard dashboard[/bold cyan] is running. Open this link to sign in:")
    console.print(server.url, soft_wrap=True, highlight=False)
    console.print(f"[dim]Scans are kept in {escape(str(server.store.directory))}. Press Ctrl+C to stop.[/dim]")
    if open_browser:
        webbrowser.open(server.url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        console.print("Stopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    sys.exit(app())
