"""Building blocks shared by every HTML page SkillGuard produces.

Reports quote text from untrusted projects, so the rules here are strict: values
go through :func:`e`, nothing is loaded from the network, and a content security
policy blocks any script other than the ones written in this package.
"""

from __future__ import annotations

import base64
import hashlib
import html
from functools import lru_cache
from importlib.resources import files
from typing import Iterable

from skillguard import __version__
from skillguard.core.verdict import DANGEROUS, HIGH_RISK, REVIEW, SAFE

PROJECT_URL = "https://github.com/CapedCrusader77/skillguard-oss"

VERDICT_CLASSES = {DANGEROUS: "dangerous", HIGH_RISK: "high", REVIEW: "review", SAFE: "safe"}
VERDICT_ICONS = {DANGEROUS: "critical", HIGH_RISK: "high", REVIEW: "medium", SAFE: "good"}
VERDICT_LABELS = {DANGEROUS: "Dangerous", HIGH_RISK: "High risk", REVIEW: "Review recommended", SAFE: "Safe"}
VERDICT_ADVICE = {
    DANGEROUS: "Do not install this until the critical findings are resolved.",
    HIGH_RISK: "Have someone review the findings below before installing this.",
    REVIEW: "Nothing here is proven harmful. Read the findings below before you trust it.",
    SAFE: "No high or critical findings.",
}
SEVERITY_LABELS = {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"}

# Each severity has its own outline, so the icons work without color.
_ICONS = {
    "critical": '<path d="M7.2 1h5.6L19 7.2v5.6L12.8 19H7.2L1 12.8V7.2z" fill="currentColor"/><path d="M10 5.2v6M10 14v.9" stroke="var(--page)" stroke-width="2.1" stroke-linecap="round"/>',
    "high": '<path d="M10 1.8 19 18H1z" fill="currentColor" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/><path d="M10 7.4v4.8M10 14.9v.6" stroke="var(--page)" stroke-width="2" stroke-linecap="round"/>',
    "medium": '<path d="m10 1.6 8.4 8.4-8.4 8.4L1.6 10z" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linejoin="round"/><path d="M10 6.4v4.2M10 13.3v.4" stroke="currentColor" stroke-width="2" stroke-linecap="round"/>',
    "low": '<circle cx="10" cy="10" r="7.9" fill="none" stroke="currentColor" stroke-width="2"/><path d="M6.6 10h6.8" stroke="currentColor" stroke-width="2" stroke-linecap="round"/>',
    "good": '<circle cx="10" cy="10" r="9" fill="currentColor"/><path d="m5.9 10.3 2.8 2.8 5.4-6" fill="none" stroke="var(--page)" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/>',
    "none": '<path d="M5 10h10" stroke="currentColor" stroke-width="2" stroke-linecap="round"/>',
    "chevron": '<path d="m4.5 7 5.5 6 5.5-6" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>',
    "shield": '<path d="M10 1 17.5 3.6v5.7c0 4.9-3.2 8.1-7.5 9.7-4.3-1.6-7.5-4.8-7.5-9.7V3.6z" fill="currentColor"/><path d="m6.4 9.9 2.6 2.6 4.7-5.3" fill="none" stroke="var(--page)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>',
}


def e(value: object) -> str:
    """Escape a value for HTML text and quoted attributes."""
    return html.escape(str(value), quote=True)


def icon(name: str, label: str = "") -> str:
    described = f'role="img" aria-label="{e(label)}"' if label else 'aria-hidden="true"'
    return f'<svg class="icon" viewBox="0 0 20 20" {described}><use href="#i-{name}"/></svg>'


def severity_tag(severity: str) -> str:
    key = severity.upper()
    name = key.lower() if key in SEVERITY_LABELS else "low"
    return f'<span class="tag {name}">{icon(name)}{e(SEVERITY_LABELS.get(key, severity))}</span>'


def verdict_tag(verdict: str) -> str:
    known = verdict if verdict in VERDICT_CLASSES else REVIEW
    label = VERDICT_LABELS.get(verdict, verdict)
    return f'<span class="tag {VERDICT_CLASSES[known]}">{icon(VERDICT_ICONS[known])}{e(label)}</span>'


def score_class(score: int) -> str:
    """The verdict band a 0-100 score falls into."""
    return "dangerous" if score < 40 else "high" if score < 60 else "review" if score < 85 else "safe"


def plural(count: int, noun: str, many: str | None = None) -> str:
    return f"{count:,} {noun if count == 1 else many or noun + 's'}"


def score_scale(score: int, caption: tuple[str, str] = ("out of 100", "trust score")) -> str:
    """The trust score on its bands: a number alone does not say what is good."""
    bands = (("dangerous", "Dangerous", "0"), ("high", "High risk", "40"), ("review", "Review", "60"), ("safe", "Safe", "85"))
    active = score_class(score)
    track = "".join(f'<span class="{"on" if key == active else ""}"></span>' for key, _, _ in bands)
    names = "".join(f'<span class="{"on" if key == active else ""}">{name}<br><span class="num">{start}</span></span>' for key, name, start in bands)
    return (
        f'<div class="score"><div class="figure num">{score}<small>{e(caption[0])}<br>{e(caption[1])}</small></div>'
        f'<div class="scale" role="img" aria-label="Trust score {score} of 100, in the {active} band">'
        f'<i class="marker" style="left:{max(1, min(99, score))}%"></i><div class="track">{track}</div><div class="names">{names}</div></div></div>'
    )


def meter(label: str, score: int) -> str:
    return (
        f'<li><span>{e(label)}</span><span class="bar"><i class="{score_class(score)}" style="width:{max(0, min(100, score))}%"></i></span>'
        f'<b>{score}</b></li>'
    )


@lru_cache(maxsize=None)
def asset(name: str) -> str:
    return files("skillguard.reports").joinpath("assets", name).read_text(encoding="utf-8")


def content_security_policy(scripts: Iterable[str], *, connect: str = "'none'") -> str:
    hashes = " ".join(f"'sha256-{base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()}'" for script in scripts)
    return (
        f"default-src 'none'; script-src {hashes or chr(39) + 'none' + chr(39)}; style-src 'unsafe-inline'; img-src data:; "
        f"connect-src {connect}; base-uri 'none'; form-action 'none'"
    )


def topbar(target: str, *, home: str | None = None, actions: str = "") -> str:
    brand = f'{icon("shield")}<span>SkillGuard</span>'
    logo = f'<a class="brand" href="{e(home)}">{brand}</a>' if home else f'<span class="brand">{brand}</span>'
    return (
        f'<header class="topbar"><div class="wrap">{logo}<span class="target" title="{e(target)}">{e(target)}</span>{actions}'
        '<button class="button quiet" id="theme" type="button" hidden>Dark theme</button></div></header>'
    )


def footer(*notes: str) -> str:
    return (
        '<footer><div class="wrap">'
        f'<span>Created by <a href="{PROJECT_URL}">SkillGuard</a> {e(__version__)}</span>'
        + "".join(f"<span>{note}</span>" for note in notes)
        + "</div></footer>"
    )


def page(title: str, body: str, *, script: str = "", connect: str = "'none'") -> str:
    """A complete document with every style, icon, and script inlined."""
    sprite = "".join(f'<symbol id="i-{name}" viewBox="0 0 20 20">{shape}</symbol>' for name, shape in _ICONS.items())
    scripts = [script] if script else []
    return (
        '<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        f'<meta http-equiv="Content-Security-Policy" content="{e(content_security_policy(scripts, connect=connect))}">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta name="referrer" content="no-referrer">\n'
        f'<meta name="generator" content="SkillGuard {e(__version__)}">\n'
        f"<title>{e(title)}</title>\n<style>{asset('ui.css')}</style>\n</head>\n<body>\n"
        '<a class="skip" href="#content">Skip to the content</a>\n'
        f'<svg width="0" height="0" style="position:absolute" aria-hidden="true">{sprite}</svg>\n'
        f"{body}\n" + "".join(f"<script>{item}</script>\n" for item in scripts) + "</body>\n</html>\n"
    )
