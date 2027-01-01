"""HTML for the local dashboard. Reports themselves come from html_report."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import PurePath

from skillguard.audit import TARGET_WITH_PACKAGES
from skillguard.core.diff import ReportDiff
from skillguard.core.registries import parse_package
from skillguard.core.rules import CATEGORY_LABELS, RULES, get_rule, severity_rank
from skillguard.models.finding import Finding
from skillguard.reports.html_page import (
    VERDICT_LABELS,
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
from skillguard.web.store import ScanEntry


def _navigation(current: str) -> str:
    items = (("/", "Scans"), ("/rules", "Rules"))
    links = "".join(f'<a href="{href}"{" aria-current=page" if href == current else ""}>{label}</a>' for href, label in items)
    return f'<nav class="site" aria-label="Main">{links}</nav>'


def _document(title: str, current: str, content: str, token: str) -> str:
    body = (
        f'{topbar("", home="/", actions=_navigation(current))}'
        f'<main id="content" data-token="{e(token)}"><div class="wrap">{content}</div></main>'
        f'{footer("Runs on this computer only. Nothing is uploaded.")}'
    )
    return page(f"{title} | SkillGuard", body, script=asset("report.js") + asset("app.js"), connect="'self'")


def _when(moment: datetime) -> str:
    seconds = max(0, int((datetime.now(UTC) - moment).total_seconds()))
    if seconds < 60:
        text = "just now"
    elif seconds < 3600:
        text = f"{plural(seconds // 60, 'minute')} ago"
    elif seconds < 86400:
        text = f"{plural(seconds // 3600, 'hour')} ago"
    elif seconds < 86400 * 14:
        text = f"{plural(seconds // 86400, 'day')} ago"
    else:
        text = f"{moment.day} {moment:%b %Y}"
    return f'<time datetime="{moment.isoformat()}" title="{moment.day} {moment:%B %Y, %H:%M} UTC">{text}</time>'


def _change(entry: ScanEntry, previous: ScanEntry | None) -> str:
    if previous is None:
        return ""
    difference = entry.trust - previous.trust
    if difference == 0:
        return ""
    direction = "good" if difference > 0 else "critical"
    return f'<span class="tag {direction} small">{"↑" if difference > 0 else "↓"} {abs(difference)}</span>'


def home_page(entries: list[ScanEntry], previous: dict[str, ScanEntry | None], token: str, *, sandbox: bool, target: str = "") -> str:
    sandbox_option = (
        '<label class="check"><input type="checkbox" name="runtime"> <span>Also run it in a sandbox<br>'
        '<span class="muted small">Python and Node.js tools. Dependencies are downloaded first; the tool itself gets no network access and cannot see your files.</span></span></label>'
        if sandbox else
        '<label class="check off"><input type="checkbox" name="runtime" disabled> <span>Also run it in a sandbox<br>'
        '<span class="muted small">Needs Linux with bubblewrap and strace.</span></span></label>'
    )
    form = (
        '<section class="start"><h1 class="page-title">Check a skill or MCP server before you install it</h1>'
        '<form id="scan-form"><label for="target">GitHub address, package, or folder on this computer</label>'
        f'<div class="row"><input class="field" id="target" name="target" value="{e(target)}" required autocomplete="off" spellcheck="false" '
        'placeholder="https://github.com/owner/repository or npm:package-name">'
        '<button class="button primary" type="submit">Scan</button></div>'
        '<div class="options"><label class="check"><input type="checkbox" name="full" checked> <span>Dependencies, secrets, containers, and workflows<br>'
        f'<span class="muted small">Recommended. Turn off to check only code and agent instructions.</span></span></label>{sandbox_option}</div>'
        '</form><p id="progress" class="progress" role="status" hidden></p>'
        '<form id="audit-form" class="second"><div><h2>Already using some?</h2>'
        '<p class="muted">Checks the MCP servers and skills set up in Claude, Cursor, VS Code, Codex, Gemini, and other apps on this computer.</p>'
        '<label class="check"><input type="checkbox" name="packages"> <span>Also download and check the packages they run</span></label></div>'
        '<button class="button" type="submit">Check this computer</button></form></section>'
    )
    if entries:
        rows = "".join(_entry(entry, previous.get(entry.id)) for entry in entries)
        history = (
            '<div class="table-scroll"><table class="stack history"><thead><tr><th scope="col">Project</th><th scope="col">Verdict</th>'
            '<th scope="col">Trust score</th><th scope="col" class="number">Critical</th><th scope="col" class="number">High</th>'
            f'<th scope="col">Scanned</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead><tbody>{rows}</tbody></table></div>'
        )
        note = plural(len(entries), "scan")
    else:
        history = '<div class="empty"><strong>No scans yet</strong>Results of your scans are kept here, so you can see what changed when you scan again.</div>'
        note = ""
    content = f'{form}<section class="block"><header><h2>Recent scans</h2><p>{note}</p></header>{history}</section>'
    return _document("Scans", "/", content, token)


def _entry(entry: ScanEntry, previous: ScanEntry | None) -> str:
    again = f'data-rescan="{e(entry.target)}" data-full="{str(entry.full).lower()}" data-runtime="{str(entry.runtime).lower()}"'
    kind = [label for active, label in ((entry.full, "full"), (entry.runtime, "sandboxed run")) if active] or ["code only"]
    if entry.audit:
        shown, place = "This computer", "Installed MCP servers and skills"
        packages = entry.target == TARGET_WITH_PACKAGES
        kind = [plural(entry.repositories, "item") + (", with packages" if packages else "")]
        again = f'data-rescan data-audit="{str(packages).lower()}"'
    elif entry.target.startswith("https://github.com/"):
        shown, place = entry.target.removeprefix("https://github.com/"), "GitHub"
    elif package := parse_package(entry.target):
        shown, place = package.name + (f" {package.version}" if package.version else ""), {"npm": "npm", "pypi": "PyPI"}[package.registry]
    else:
        path = PurePath(entry.target)
        shown, place = path.name or entry.target, str(path.parent)
    if entry.repositories > 1 and not entry.audit:
        kind.append(plural(entry.repositories, "project"))
    compare = f'<a class="button quiet" href="/scans/{entry.id}/changes">Changes</a>' if previous else ""
    return (
        f'<tr><td><a class="project" href="/scans/{entry.id}">{e(shown)}</a><br><span class="muted small">{e(place)}<br>{e(", ".join(kind).capitalize())}</span></td>'
        f'<td data-label="Verdict">{verdict_tag(entry.verdict)}</td>'
        f'<td data-label="Trust score"><div class="score-cell"><span class="bar"><i class="{score_class(entry.trust)}" style="width:{entry.trust}%"></i></span>'
        f'<span><b class="num">{entry.trust}</b> {_change(entry, previous)}</span></div></td>'
        f'<td data-label="Critical" class="number">{entry.critical}</td><td data-label="High" class="number">{entry.high}</td>'
        f'<td data-label="Scanned">{_when(entry.created)}</td>'
        f'<td class="actions">{compare}<button class="button quiet" type="button" {again}>Scan again</button>'
        f'<button class="button quiet" type="button" data-delete="{entry.id}">Delete</button></td></tr>'
    )


def changes_page(entry: ScanEntry, previous: ScanEntry, diff: ReportDiff, token: str) -> str:
    verdicts = verdict_tag(diff.verdict_after)
    if diff.verdict_before != diff.verdict_after:
        verdicts = f'<span class="muted">{e(VERDICT_LABELS.get(diff.verdict_before, diff.verdict_before))} →</span> {verdicts}'
    sign = f"{diff.trust_change:+d}" if diff.trust_change else "no change"
    facts = (
        f"<div><dt>Verdict</dt><dd class=\"text\">{verdicts}</dd></div>"
        f"<div><dt>Trust score</dt><dd>{diff.trust_after} <small class=\"muted\">{sign}</small></dd></div>"
        f"<div><dt>New findings</dt><dd>{len(diff.added)}</dd></div>"
        f"<div><dt>Resolved findings</dt><dd>{len(diff.resolved)}</dd></div>"
    )
    notes = ""
    if diff.gained_capabilities:
        notes += f'<li><span class="tag high">{icon("high")}</span><span>Now does more: {e(", ".join(diff.gained_capabilities))}</span></li>'
    if diff.lost_capabilities:
        notes += f'<li><span class="tag good">{icon("good")}</span><span>Now does less: {e(", ".join(diff.lost_capabilities))}</span></li>'
    if diff.is_empty:
        sections = '<section class="block"><div class="empty"><strong>Nothing changed</strong>Both scans have the same findings and capabilities.</div></section>'
    else:
        sections = _change_list("New", diff.added, entry.id, "Nothing new was found.") + _change_list("Resolved", diff.resolved, previous.id, "Nothing was resolved.")
    content = (
        f'<section class="block"><header><h1 class="page-title">What changed</h1><p>{e(entry.target)}</p></header><dl class="facts">{facts}</dl>'
        + (f'<ul class="notes">{notes}</ul>' if notes else "")
        + f'<p class="muted" style="margin-top:1.25rem">Compared with the <a href="/scans/{previous.id}">scan from {previous.created.day} {previous.created:%B %Y, %H:%M} UTC</a>. '
        f'<a href="/scans/{entry.id}">Open the full report</a></p></section>{sections}'
    )
    return _document("What changed", "", content, token)


def _change_list(title: str, findings: list[Finding], scan_id: str, nothing: str) -> str:
    items = "".join(
        f'<li>{severity_tag(f.severity)}<div><strong><a href="/scans/{scan_id}#f-{e(f.fingerprint)}">{e(rule.title if (rule := get_rule(f.id)) else f.message)}</a></strong>'
        f'<span>{e(f.message)}</span><span class="place">{e(f.file)}:{f.line}</span></div></li>'
        for f in findings
    )
    body = f'<div class="top-findings single"><ul>{items}</ul></div>' if items else f'<p class="muted">{nothing}</p>'
    return f'<section class="block"><header><h2>{title}</h2><p>{plural(len(findings), "finding")}</p></header>{body}</section>'


def rules_page(token: str) -> str:
    rows = "".join(
        f'<details class="finding" id="{rule.id}" data-severity="{rule.severity}" data-category="{rule.category}">'
        f'<summary>{severity_tag(rule.severity)}<div class="what"><div class="title">{e(rule.title)}</div>'
        f'<div class="message">{rule.id} · {e(rule.category_label)}</div></div><span class="chevron">{icon("chevron")}</span></summary>'
        f'<div class="body"><div class="explain"><div><h4>Why it matters</h4><p>{e(rule.description)}</p></div>'
        f"<div><h4>What to do</h4><p>{e(rule.remediation)}</p></div></div></div></details>"
        for rule in sorted(RULES.values(), key=lambda r: (severity_rank(r.severity), r.category_label, r.id))
    )
    toggles = "".join(
        f'<button class="toggle" type="button" value="{severity}" aria-pressed="true">{icon(severity.lower())}{severity.capitalize()} '
        f'<span class="count">{sum(1 for r in RULES.values() if r.severity == severity)}</span></button>'
        for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    )
    options = "".join(f'<option value="{key}">{e(label)}</option>' for key, label in sorted(CATEGORY_LABELS.items(), key=lambda item: item[1]))
    content = (
        f'<section class="block" data-findings><header><h1 class="page-title">{len(RULES)} rules</h1><p>Everything SkillGuard looks for.</p></header>'
        f'<div class="filters" hidden><div class="toggles" role="group" aria-label="Severity">{toggles}</div>'
        '<label class="visually-hidden" for="category">Category</label>'
        f'<select class="field" id="category"><option value="">All categories</option>{options}</select>'
        '<label class="visually-hidden" for="search">Search rules</label>'
        '<input class="field search" id="search" type="search" placeholder="Search rules" autocomplete="off"></div>'
        f'<p class="result-count" role="status"></p><div>{rows}</div>'
        '<div class="empty no-match" hidden><strong>No rule matches these filters</strong><button class="button clear" type="button">Show all rules</button></div></section>'
    )
    return _document("Rules", "/rules", content, token)


def message_page(title: str, text: str) -> str:
    content = f'<section class="block"><h1 class="page-title">{e(title)}</h1><p style="margin-top:1rem">{text}</p></section>'
    return page(f"{title} | SkillGuard", f'{topbar("", home="/")}<main id="content"><div class="wrap">{content}</div></main>')
