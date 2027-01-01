"""The HTML security report: one self-contained file."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from skillguard.core.rules import CATEGORY_LABELS, get_rule, severity_rank
from skillguard.core.trust_score import TrustScoreReport
from skillguard.models.finding import Finding
from skillguard.models.report import PackageInfo, PermissionLevel, PortfolioSummary, Report, RepositoryReport
from skillguard.reports.html_page import (
    SEVERITY_LABELS,
    VERDICT_ADVICE,
    VERDICT_CLASSES,
    VERDICT_LABELS,
    asset,
    e,
    footer,
    icon,
    meter,
    page,
    plural,
    score_scale,
    severity_tag,
    topbar,
    verdict_tag,
)

# (field, label, text by level). One phrase per level says more than "HIGH".
_CAPABILITIES = (
    ("command_execution", "Commands", {"HIGH": "Runs other programs", "NONE": "Runs no other programs"}),
    ("network_access", "Network", {"HIGH": "Sends data to other servers", "MEDIUM": "Contacts other servers", "NONE": "No network use found"}),
    ("filesystem_access", "Files", {"HIGH": "Writes, deletes, or lists files", "MEDIUM": "Opens files", "NONE": "No file access found"}),
    ("environment_access", "Secrets", {"HIGH": "Reads keys or credentials", "MEDIUM": "Reads environment variables", "NONE": "Reads no environment variables"}),
    ("database_access", "Database", {"HIGH": "Uses a database", "NONE": "No database use found"}),
    ("browser_automation", "Browser", {"HIGH": "Controls a web browser", "NONE": "No browser control found"}),
    ("container_management", "Container", {"HIGH": "Container setup has risky steps", "MEDIUM": "Ships a container setup", "NONE": "No container setup found"}),
    ("git_operations", "CI workflows", {"HIGH": "Workflows have risky steps", "MEDIUM": "Ships CI workflows", "NONE": "No CI findings"}),
)

_BEHAVIORS = (
    ("command_execution", "Command execution", "command execution"),
    ("network_access", "Network access", "network access"),
    ("filesystem_access", "Filesystem access", "filesystem access"),
    ("credential_access", "Credential access", "credential access"),
    ("database_access", "Database access", "database usage"),
    ("browser_automation", "Browser automation", "browser automation"),
    ("email_access", "Email access", "email usage"),
)

_DESTINATION_RULE = "NET201"

# What the rows of a report with several results are called.
_NOUNS = {"scan": ("project", "projects"), "audit": ("installed item", "installed items")}


def write_html_report(report: Report, trust_report: TrustScoreReport | None, output_path: str = "report.html") -> Path:
    path = Path(output_path).resolve()
    path.write_text(render_html_report(report, trust_report), encoding="utf-8")
    return path


def render_html_report(report: Report, trust_report: TrustScoreReport | None = None, *, home: str | None = None, actions: str = "") -> str:
    """Render a report. The local dashboard adds a ``home`` link and ``actions``."""
    repositories = report.repositories or [_single_repository(report, trust_report)]
    summary = report.portfolio_summary or _summary_for(repositories[0], report)
    target = (report.metadata.target if report.metadata else "") or repositories[0].name
    several = len(repositories) > 1
    nouns = _NOUNS["audit" if report.metadata and report.metadata.kind == "audit" else "scan"]

    body = [
        topbar(target, home=home, actions=actions),
        _verdict(summary, repositories, nouns),
        '<nav class="sections" aria-label="Report sections" hidden><div class="wrap"></div></nav>',
        '<main id="content"><div class="wrap">',
        _package_block(report.metadata.package) if report.metadata and report.metadata.package else "",
        _repository_table(repositories, nouns) if several else "",
        *(_repository(index, repository, several) for index, repository in enumerate(repositories)),
        "</div></main>",
        footer(*_provenance(report, summary)),
    ]
    name = plural(len(repositories), *nouns) if several else repositories[0].name
    title = f"{VERDICT_LABELS.get(summary.verdict, summary.verdict)}: {name} | SkillGuard report"
    return page(title, "\n".join(part for part in body if part), script=asset("report.js"))


def _single_repository(report: Report, trust_report: TrustScoreReport | None) -> RepositoryReport:
    """Wrap a report that has no per-repository results."""
    return RepositoryReport(
        name="Scanned project",
        path=".",
        score=report.score,
        risk=report.risk,
        trust_score=trust_report or report.trust_score,
        permission_footprint=report.permission_footprint,
        findings=report.findings,
        evaluation_report=report.evaluation_report,
        runtime_verification=report.runtime_verification,
        project_type=report.project_type,
        verdict=report.executive_summary.verdict,
    )


def _summary_for(repository: RepositoryReport, report: Report) -> PortfolioSummary:
    return PortfolioSummary(
        total_repositories=1,
        total_files=repository.coverage.files_scanned if repository.coverage else 0,
        overall_trust_score=repository.trust_score.overall_score,
        overall_risk_score=report.score,
        overall_risk_level=report.risk,
        verdict=report.executive_summary.verdict,
        message=report.executive_summary.message,
    )


def _provenance(report: Report, summary: PortfolioSummary) -> list[str]:
    notes = [e(f"{plural(summary.total_files, 'source file')} scanned")]
    if report.metadata and report.metadata.generated_at:
        try:
            moment = datetime.fromisoformat(report.metadata.generated_at)
            notes.append(f'<time datetime="{e(report.metadata.generated_at)}">{moment.day} {moment:%B %Y, %H:%M} UTC</time>')
        except ValueError:
            pass
    return notes


# ------------------------------------------------------------------------ verdict


def _verdict(summary: PortfolioSummary, repositories: list[RepositoryReport], nouns: tuple[str, str]) -> str:
    verdict = summary.verdict
    if len(repositories) == 1:
        reasons = repositories[0].verdict_reasons
        advice = _safe_advice(repositories[0]) if verdict == "SAFE" else VERDICT_ADVICE.get(verdict, summary.message)
        scale = score_scale(summary.overall_trust_score)
    else:
        # The verdict follows the weakest repository, so the scale does too. An
        # average would place a dangerous portfolio in a better band.
        scale = score_scale(
            summary.deciding_trust_score,
            ("lowest trust score", f"average {summary.overall_trust_score}"),
        )
        reasons = [
            f"{plural(count, *nouns)} rated {VERDICT_LABELS[name].lower()}"
            for name in reversed(VERDICT_LABELS_ORDER)
            if (count := sum(1 for r in repositories if r.verdict == name))
        ]
        advice = summary.message
    items = "".join(f"<li>{e(reason)}</li>" for reason in reasons)
    return (
        f'<section class="verdict {VERDICT_CLASSES.get(verdict, "review")}" aria-label="Verdict"><div class="wrap">'
        f"<div><h1>{e(VERDICT_LABELS.get(verdict, verdict))}</h1><p class=\"advice\">{e(advice)}</p>"
        + (f'<ul class="reasons">{items}</ul>' if items else "")
        + f"</div>{scale}</div></section>"
    )


def _safe_advice(repository: RepositoryReport) -> str:
    """Claim no more than the scan has shown."""
    if repository.coverage and not repository.coverage.full_analysis:
        return "No high or critical findings in the code or agent instructions. Secrets and dependencies were not checked."
    if repository.evaluation_report:
        return "No high or critical findings, and the code does what its description says."
    return VERDICT_ADVICE["SAFE"]


def _package_block(package: PackageInfo) -> str:
    registry = {"npm": "npm", "pypi": "PyPI"}.get(package.registry, package.registry)
    facts = [
        ("Version", package.version),
        ("Published", _long_date(package.published)),
        ("First published", _long_date(package.first_published)),
        ("Releases", str(package.releases) if package.releases else ""),
        ("Maintainers", str(package.maintainers) if package.maintainers else ""),
        ("Provenance", "Attested" if package.attested else "Not attested" if package.registry == "npm" else ""),
    ]
    items = "".join(f'<div><dt>{label}</dt><dd class="text">{e(value)}</dd></div>' for label, value in facts if value)
    source = package.repository.removeprefix("git+").removesuffix(".git").replace("git://", "https://")
    link = f'<p class="muted small">Source repository named by the author: {e(source)}</p>' if source else ""
    return (
        f'<section class="block package"><header><h2>{e(package.name)} on {e(registry)}</h2><p>The published package was scanned, not its repository.</p></header>'
        f'<dl class="facts">{items}</dl>{link}</section>'
    )


def _long_date(value: str) -> str:
    try:
        moment = datetime.fromisoformat(value)
    except ValueError:
        return ""
    return f"{moment.day} {moment:%B %Y}"


VERDICT_LABELS_ORDER = ("SAFE", "REVIEW RECOMMENDED", "HIGH RISK", "DANGEROUS")


def _repository_table(repositories: list[RepositoryReport], nouns: tuple[str, str]) -> str:
    rows = []
    for index, repository in enumerate(repositories):
        serious = sum(1 for f in repository.findings)
        rank = VERDICT_LABELS_ORDER.index(repository.verdict) if repository.verdict in VERDICT_LABELS_ORDER else 1
        rows.append(
            f'<tr data-repo="repo-{index}"><td data-value="{e(repository.name.lower())}"><a class="repo-link" href="#repo-{index}">{e(repository.name)}</a></td>'
            f'<td data-label="Verdict" data-value="{rank}">{verdict_tag(repository.verdict)}</td>'
            f'<td data-label="Trust" class="number">{repository.trust_score.overall_score}</td>'
            f'<td data-label="High or critical" class="number">{serious}</td>'
            f'<td data-label="Type">{e(repository.project_type)}</td></tr>'
        )
    heads = "".join(
        f'<th scope="col"{" class=number" if number else ""}><button type="button">{label}</button></th>'
        for label, number in ((nouns[0].capitalize(), False), ("Verdict", False), ("Trust", True), ("High or critical", True), ("Type", False))
    )
    return (
        f'<section class="block" id="overview" data-nav="All {nouns[1]}"><header><h2>{plural(len(repositories), *nouns)}</h2><p>Choose one to see its findings.</p></header>'
        f'<div class="table-scroll"><table class="stack" data-sortable><thead><tr>{heads}</tr></thead><tbody>{"".join(rows)}</tbody></table></div></section>'
    )


# --------------------------------------------------------------------- repository


def _repository(index: int, repository: RepositoryReport, several: bool) -> str:
    prefix = f"r{index}"
    findings = sorted(
        [f for f in (*repository.findings, *repository.observations) if f.id != _DESTINATION_RULE],
        key=lambda f: (severity_rank(f.severity), f.file, f.line),
    )
    heading = ""
    if several:
        heading = (
            f'<section class="block"><header><h2>{e(repository.name)}</h2>{verdict_tag(repository.verdict)}</header>'
            + (f'<p class="muted small">{e(shown)}</p>' if (shown := _shown_path(repository)) != repository.name else "")
            + (f'<ul class="reasons">{"".join(f"<li>{e(reason)}</li>" for reason in repository.verdict_reasons)}</ul>' if repository.verdict_reasons else "")
            + "</section>"
        )
    parts = [
        heading,
        _findings_block(prefix, findings, repository),
        _overview_block(prefix, repository),
        _claims_block(prefix, repository),
        _runtime_block(prefix, repository),
        _coverage_block(prefix, repository),
    ]
    return f'<div class="repo" id="repo-{index}">{"".join(parts)}</div>'


def _shown_path(repository: RepositoryReport) -> str:
    """Reports get shared, so a full path, with someone's name in it, stays out."""
    if Path(repository.path).is_absolute():
        return repository.relative_root or "The scanned folder itself"
    return repository.path


def _findings_block(prefix: str, findings: list[Finding], repository: RepositoryReport) -> str:
    counts = {severity: sum(1 for f in findings if f.severity.upper() == severity) for severity in SEVERITY_LABELS}
    toggles = "".join(
        # LOW entries only describe what the code can do, so they start hidden
        # unless there is nothing else to show.
        f'<button class="toggle" type="button" value="{severity}" aria-pressed="{str(bool(count) and (severity != "LOW" or not any(counts[s] for s in ("CRITICAL", "HIGH", "MEDIUM")))).lower()}"'
        f'{"" if count else " disabled"}>{icon(severity.lower())}{SEVERITY_LABELS[severity]} <span class="count">{count}</span></button>'
        for severity, count in counts.items()
    )
    categories = sorted({f.category for f in findings}, key=lambda c: CATEGORY_LABELS.get(c, c))
    options = "".join(f'<option value="{e(c)}">{e(CATEGORY_LABELS.get(c, c))}</option>' for c in categories)
    if findings:
        content = (
            f'<div class="filters" hidden><div class="toggles" role="group" aria-label="Severity">{toggles}</div>'
            f'<label class="visually-hidden" for="{prefix}-category">Category</label>'
            f'<select class="field" id="{prefix}-category"><option value="">All categories</option>{options}</select>'
            f'<label class="visually-hidden" for="{prefix}-search">Search findings</label>'
            f'<input class="field search" id="{prefix}-search" type="search" placeholder="Search by file, rule, or text" autocomplete="off"></div>'
            '<p class="result-count" role="status"></p>'
            # The first critical finding starts open, to show what a finding holds.
            f'<div{" class=long" if len(findings) > 150 else ""}>{"".join(_finding(f, opened=index == 0 and f.severity.upper() == "CRITICAL") for index, f in enumerate(findings))}</div>'
            '<div class="empty no-match" hidden><strong>No finding matches these filters</strong>'
            '<button class="button clear" type="button">Show all findings</button></div>'
        )
    else:
        content = f'<div class="empty"><strong>No findings</strong>{e(_checked_sentence(repository))}</div>'
    serious = counts["CRITICAL"] + counts["HIGH"]
    note = f"{plural(serious, 'finding')} of high or critical severity" if serious else "Nothing of high or critical severity"
    return _block(prefix, "findings", "Findings", content, note, attributes=" data-findings")


def _checked_sentence(repository: RepositoryReport) -> str:
    if repository.coverage and not repository.coverage.full_analysis:
        return "Source code and agent instructions were checked. Secrets, dependencies, containers, and workflows were not; run with --full to include them."
    return "Source code, agent instructions, secrets, dependencies, containers, and workflows were checked."


def _finding(finding: Finding, *, opened: bool = False) -> str:
    rule = get_rule(finding.id)
    title = rule.title if rule else finding.message
    place = f"{finding.file}:{finding.line}" + (f" and {finding.occurrences - 1} more in this file" if finding.occurrences > 1 else "")
    # Messages such as "subprocess.run detected" only repeat the rule title.
    repeats = finding.message == title or finding.message.endswith(" detected")
    detail = "" if repeats and rule else f'<p class="message">{e(finding.message)}</p>'
    severity = finding.severity.upper()

    explanation = ""
    if rule:
        explanation = (
            f'<div class="explain"><div><h4>Why it matters</h4><p>{e(rule.description)}</p></div>'
            f"<div><h4>What to do</h4><p>{e(rule.remediation)}</p></div></div>"
        )
    snippet = ""
    if finding.snippet:
        snippet = f'<div class="snippet"><span class="line">{finding.line}</span><code>{e(finding.snippet)}</code></div>'
    reference = ""
    if rule and rule.cwe:
        number = rule.cwe.removeprefix("CWE-")
        reference = f'<a href="https://cwe.mitre.org/data/definitions/{e(number)}.html" rel="noreferrer">{e(rule.cwe)}</a>'
    confidence = "" if finding.confidence.upper() == "HIGH" else f"<span>{e(finding.confidence.capitalize())} confidence</span>"
    copied = "\n".join(filter(None, [
        f"{SEVERITY_LABELS.get(severity, severity)}: {title} ({finding.id})",
        f"{finding.file}:{finding.line}",
        finding.message if finding.message != title else "",
        f"\n    {finding.snippet}\n" if finding.snippet else "",
        f"What to do: {rule.remediation}" if rule else "",
    ]))
    anchor = f' id="f-{e(finding.fingerprint)}"' if finding.fingerprint else ""
    link = f'<a href="#f-{e(finding.fingerprint)}">Link to this finding</a>' if finding.fingerprint else ""
    return (
        f'<details class="finding"{anchor} data-severity="{e(severity)}" data-category="{e(finding.category)}"{" open" if opened else ""}>'
        f'<summary>{severity_tag(severity)}<div class="what"><div class="title">{e(title)}</div>{detail}<div class="place">{e(place)}</div></div>'
        f'<span class="chevron">{icon("chevron")}</span></summary>'
        f'<div class="body">{snippet}{explanation}<div class="foot"><span>{e(finding.id)}</span>'
        f"<span>{e(CATEGORY_LABELS.get(finding.category, finding.category))}</span>{confidence}{reference}{link}"
        f'<button class="button quiet" type="button" data-copy="{e(copied)}">Copy as text</button></div></div></details>'
    )


# ----------------------------------------------------------------------- overview


def _overview_block(prefix: str, repository: RepositoryReport) -> str:
    items = []
    for name, label, phrases in _CAPABILITIES:
        level: PermissionLevel = getattr(repository.permission_footprint, name)
        phrase = phrases.get(level.value) or phrases.get("HIGH", "")
        active = level != PermissionLevel.NONE
        mark = "high" if level == PermissionLevel.HIGH else "medium" if active else "none"
        items.append(
            f'<li class="{"" if active else "off"}"><span class="tag {mark if active else "low"}">{icon(mark)}</span>'
            f"<div><strong>{e(phrase)}</strong><span class=\"muted small\">{e(label)}</span></div></li>"
        )
    scores = repository.trust_score
    areas = [
        ("Agent safety", scores.agent_safety),
        ("Code safety", scores.code_safety),
        ("Network", scores.network_risk),
        ("Supply chain", scores.supply_chain_safety),
        ("Secrets", scores.secrets_hygiene),
        ("Containers", scores.container_security),
    ]
    partial = repository.coverage is not None and not repository.coverage.full_analysis
    note = "Only code and agent instructions were checked" if partial else "100 means no high or critical finding"
    if partial:
        areas = areas[:3]
    destinations = _destinations(repository)
    return (
        '<div class="columns block">'
        + _block(prefix, "capabilities", "What it can do", f'<ul class="capabilities">{"".join(items)}</ul>', f"{repository.project_type} project")
        + _block(prefix, "scores", "Score by area", f'<ul class="meters">{"".join(meter(label, value) for label, value in areas)}</ul>{destinations}', note, nav=False)
        + "</div>"
    )


def _destinations(repository: RepositoryReport) -> str:
    """Hosts named in the source, listed once instead of one finding each."""
    hosts: dict[str, str] = {}
    for finding in repository.observations:
        if finding.id == _DESTINATION_RULE:
            hosts.setdefault(finding.message.removeprefix("External Destination: "), f"{finding.file}:{finding.line}")
    if not hosts:
        return ""
    items = "".join(f'<li title="{e(place)}">{e(host)}</li>' for host, place in sorted(hosts.items()))
    return (
        f'<h3 style="margin:1.75rem 0 0.5rem">{plural(len(hosts), "external address", "external addresses")} in the source</h3>'
        f'<ul class="observed">{items}</ul>'
    )


# ------------------------------------------------------------------------- claims


def _claims_block(prefix: str, repository: RepositoryReport) -> str:
    evaluation = repository.evaluation_report
    if evaluation is None:
        return ""
    undeclared = {item.removeprefix("Undeclared ") for item in evaluation.mismatches}
    rows = []
    for field, label, name in _BEHAVIORS:
        if not getattr(evaluation.observed_behavior, field):
            continue
        matches = name not in undeclared
        status = f'<span class="tag good">{icon("good")}Matches</span>' if matches else f'<span class="tag high">{icon("high")}Not mentioned</span>'
        variables = ", ".join(evaluation.undocumented_variables[:8]) if field == "credential_access" else ""
        detail = f'<br><span class="muted small">Reads {e(variables)}</span>' if variables else ""
        rows.append(f'<tr><td>{label}{detail}</td><td data-label="Description">{status}</td></tr>')
    if rows:
        table = (
            '<div class="table-scroll"><table class="stack"><thead><tr><th scope="col">What the code does</th>'
            f'<th scope="col">Description</th></tr></thead><tbody>{"".join(rows)}</tbody></table></div>'
        )
    else:
        table = '<p class="muted">The code uses none of the capabilities that are compared.</p>'
    ai = ""
    if evaluation.ai_verdict:
        remarks = "".join(f"<li>{icon('medium')}<span>{e(item)}</span></li>" for item in evaluation.ai_assessment or [])
        ai = (
            f'<h3 style="margin:1.75rem 0 0.5rem">AI review: {e(evaluation.ai_verdict.capitalize())}</h3>'
            + (f'<ul class="notes">{remarks}</ul>' if remarks else "<p>No remarks.</p>")
            + '<p class="muted small" style="margin-top:.75rem">This opinion can only make the overall verdict stricter. It is based on text written by the project’s author.</p>'
        )
    categories = ", ".join(category.value for category in evaluation.claimed_categories)
    content = f'<p class="claim">{e(evaluation.claimed_purpose)}</p>{table}{ai}'
    return _block(prefix, "claims", "Does it do what it says?", content, f"{evaluation.verdict}. Topics found: {categories}" if categories else evaluation.verdict, nav_label="Claims")


# ------------------------------------------------------------------------ runtime


def _runtime_block(prefix: str, repository: RepositoryReport) -> str:
    verification = repository.runtime_verification
    if verification is None:
        return ""
    runtime = verification.runtime_profile
    if not verification.verification_available:
        reason = runtime.error or f"Status: {runtime.status.replace('_', ' ')}"
        content = (
            f'<div class="empty"><strong>The tool did not complete a run</strong>{e(reason)}. '
            "No runtime score was given, and the verdict cannot be Safe.</div>"
        )
        return _block(prefix, "runtime", "What happened when it ran", content, "Sandboxed run", nav_label="Runtime")
    facts = (
        ("Runtime score", f"{verification.verification_score}"),
        ("Tools used", f"{sum(1 for tool in runtime.tools if tool.called)} of {len(runtime.tools)}" if runtime.tools else "0"),
        ("Files", str(len(runtime.files_touched))),
        ("Connections", str(len(runtime.network_connections))),
        ("Programs started", str(len(runtime.subprocesses))),
        ("Duration", f"{runtime.duration_seconds:.1f} s"),
    )
    figures = "".join(f"<div><dt>{label}</dt><dd>{e(value)}</dd></div>" for label, value in facts)
    problems = "".join(
        f'<li><span class="tag {e(item.severity.lower())}">{icon(item.severity.lower() if item.severity.upper() in SEVERITY_LABELS else "medium")}</span><span>{e(item.message)}</span></li>'
        for item in verification.findings
    )
    observed = "".join(
        _observed(title, lines) for title, lines in (
            ("Files", [(f"{', '.join(item.modes)}  {item.path}", item.tools) for item in runtime.files_touched]),
            ("Connections", [(f"{_ACTIONS.get(item.operation, item.operation)}  {item.address}{f':{item.port}' if item.port else ''}", item.tools) for item in runtime.network_connections]),
            ("Programs", [(" ".join(item.arguments) or item.executable, item.tools) for item in runtime.subprocesses]),
        ) if lines
    )
    offered = "".join(
        f'<li>{e(tool.name)}{"" if tool.answered else _UNANSWERED if tool.called else _UNUSED}</li>' for tool in runtime.tools[:200]
    )
    if offered:
        observed += f'<div class="wide"><h3>Tools it offers</h3><ul class="observed spread">{offered}</ul></div>'
    if runtime.arguments:
        observed += f'<p class="muted wide">Started as its README shows, with harmless values: <code>{e(" ".join(runtime.arguments))}</code></p>'
    placeholders = ""
    if runtime.placeholder_variables:
        placeholders = f'<p class="muted" style="margin-top:1rem">Started with made-up values for {e(", ".join(runtime.placeholder_variables))}, because it does not start without them.</p>'
    content = (
        f'<dl class="facts">{figures}</dl>'
        + (f'<ul class="notes">{problems}</ul>' if problems else f'<p class="tag good">{icon("good")}Nothing beyond its description was observed.</p>')
        + placeholders
        + (f'<div class="columns runtime">{observed}</div>' if observed else "")
    )
    return _block(prefix, "runtime", "What happened when it ran", content, f"One sandboxed run of {runtime.entrypoint or 'the entry point'}, with made-up input. Connections were blocked and recorded", nav_label="Runtime")


_ACTIONS = {"resolve": "looks up", "connect": "connects to", "bind": "listens on"}
_UNANSWERED = ' <span class="when">did not answer</span>'
_UNUSED = ' <span class="when">not used</span>'


def _observed(title: str, lines: list[tuple[str, list[str]]]) -> str:
    def when(tools: list[str]) -> str:
        names = ", ".join(tools[:3]) + (f" and {len(tools) - 3} more" if len(tools) > 3 else "")
        return f' <span class="when">{e(f"while using {names}" if tools else "at the start")}</span>'

    items = "".join(f"<li>{e(line)}{when(tools)}</li>" for line, tools in lines[:200])
    return f'<div><h3>{title}</h3><ul class="observed">{items}</ul></div>'


# ----------------------------------------------------------------------- coverage


def _coverage_block(prefix: str, repository: RepositoryReport) -> str:
    coverage = repository.coverage
    if coverage is None:
        return ""
    notes: list[tuple[str, str]] = [("good", f"{plural(coverage.files_scanned, 'source file')} scanned")]
    if not coverage.full_analysis:
        notes.append(("medium", "Secrets, dependencies, containers, and CI workflows were not checked. Run again with --full."))
    unread = [f for f in repository.observations if f.id == "COV001"]
    notes += [("medium", f"{f.file}: {f.message}") for f in unread[:20]]
    notes += [
        ("medium", f"{item.path}/ was skipped as build output ({plural(item.source_files, 'source file')})")
        for item in coverage.skipped_directories[:20]
    ]
    notes += [("high", f"A check stopped with an error: {item}") for item in coverage.failed_checks[:20]]
    if repository.suppressed:
        notes.append(("medium", f"{plural(repository.suppressed, 'finding')} hidden by a baseline"))
    if repository.runtime_verification is None:
        notes.append(("low", "The code was read, not run. Add --verify-runtime to observe one sandboxed run of a Python or Node.js tool."))
    items = "".join(f'<li><span class="tag {name}">{icon(name)}</span><span>{e(text)}</span></li>' for name, text in notes)
    return _block(prefix, "coverage", "What was checked", f'<ul class="notes">{items}</ul>', "", nav_label="Coverage")


def _block(prefix: str, key: str, title: str, content: str, note: str, *, nav: bool = True, nav_label: str = "", attributes: str = "") -> str:
    navigation = f' data-nav="{e(nav_label or title)}"' if nav else ""
    description = f"<p>{e(note)}</p>" if note else ""
    return f'<section class="block" id="{prefix}-{key}"{navigation}{attributes}><header><h2>{e(title)}</h2>{description}</header>{content}</section>'
