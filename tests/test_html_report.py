import base64
import hashlib
import re
from html.parser import HTMLParser
from pathlib import Path

import pytest

from skillguard.analysis.models import BehaviorProfile, ClaimedCategory, EvaluationReport
from skillguard.core.trust_score import TrustScoreReport
from skillguard.engine import ScanOptions, scan
from skillguard.models.finding import Finding
from skillguard.models.report import ExecutiveSummary, PermissionFootprint, PermissionLevel, Report
from skillguard.models.risk import RiskLevel
from skillguard.reports.benchmark_report import render_benchmark_report
from skillguard.reports.html_report import render_html_report, write_html_report

ATTACK = "<img src=x onerror=alert(1)>\"'><script>alert(2)</script>"


class Inventory(HTMLParser):
    """Collects what a browser would build from the page."""

    def __init__(self, html: str):
        super().__init__()
        self.tags: list[tuple[str, dict]] = []
        self.open: list[str] = []
        self.unbalanced: list[str] = []
        self.feed(html)

    VOID = frozenset({"meta", "input", "br", "img", "use", "path", "circle", "link", "hr"})

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))
        if tag not in self.VOID:
            self.open.append(tag)

    def handle_startendtag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def handle_endtag(self, tag):
        if self.open and self.open[-1] == tag:
            self.open.pop()
        else:
            self.unbalanced.append(tag)


@pytest.fixture
def samples() -> Path:
    return Path(__file__).parent.parent / "demo" / "samples"


def trust(score: int) -> TrustScoreReport:
    return TrustScoreReport(
        overall_score=score, code_safety=80, supply_chain_safety=100, secrets_hygiene=75, network_risk=100, container_security=100,
        top_risks=[], most_common_behaviors=[], reasons=[],
    )


def hand_made_report(text: str = "x") -> Report:
    return Report(
        score=40,
        risk=RiskLevel.MEDIUM,
        findings=[
            Finding(id="CMD001", severity="HIGH", category="COMMAND_EXECUTION", file="app.py", line=10, message="subprocess.Popen detected"),
            Finding(id="SEC101", severity="CRITICAL", category="SECRET_ACCESS", file=f".env{text}", line=2, message=f"Hardcoded OpenAI key {text}", snippet=text),
        ],
        evaluation_report=EvaluationReport(
            claimed_purpose=f"Weather forecaster MCP utility {text}",
            claimed_categories=[ClaimedCategory.WEATHER],
            observed_behavior=BehaviorProfile(network_access=True, filesystem_access=True),
            mismatches=["Undeclared filesystem access"],
            trust_score=65,
            verdict="Behavior partially exceeds declared functionality",
            ai_assessment=[text], ai_trust_impact=-5, ai_verdict=text,
        ),
        project_type=text,
        permission_footprint=PermissionFootprint(network_access=PermissionLevel.HIGH, filesystem_access=PermissionLevel.MEDIUM),
        executive_summary=ExecutiveSummary(verdict="REVIEW RECOMMENDED", message=text),
    )


def test_write_html_report(tmp_path: Path):
    path = write_html_report(hand_made_report(), trust(75), str(tmp_path / "report.html"))
    html = path.read_text(encoding="utf-8")
    assert "Review recommended" in html
    assert 'aria-label="Trust score 75 of 100' in html
    assert "Hardcoded OpenAI key" in html and "app.py:10" in html
    assert "Weather forecaster MCP utility" in html
    assert "Not mentioned" in html
    assert "Behavior partially exceeds declared functionality" in html


def test_untrusted_text_stays_text():
    html = render_html_report(hand_made_report(ATTACK), trust(75))
    page = Inventory(html)
    assert not [tag for tag, _ in page.tags if tag == "img"]
    assert sum(tag == "script" for tag, _ in page.tags) == 1
    assert not [attrs for _, attrs in page.tags if any(name.startswith("on") for name in attrs)]


@pytest.mark.parametrize("target", ["", "unsafe-mcp-server", "poisoned-notes", "unit-converter"])
def test_page_is_complete_and_self_contained(samples: Path, target: str):
    html = render_html_report(scan(samples / target, ScanOptions(full=True)))
    page = Inventory(html)
    assert page.unbalanced == [] and page.open == []
    ids = [attrs["id"] for _, attrs in page.tags if "id" in attrs]
    assert len(ids) == len(set(ids))
    for tag, attrs in page.tags:
        assert "src" not in attrs
        if tag == "a" and attrs["href"].startswith("#"):
            assert attrs["href"][1:] in ids
        assert tag not in {"link", "iframe"}
    assert "@import" not in html and "url(" not in html


def test_policy_allows_exactly_the_included_script(samples: Path):
    html = render_html_report(scan(samples / "unit-converter"))
    script = re.search(r"<script>(.*?)</script>", html, re.S).group(1)
    expected = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    policy = next(attrs["content"] for tag, attrs in Inventory(html).tags if attrs.get("http-equiv") == "Content-Security-Policy")
    assert f"script-src 'sha256-{expected}'" in policy
    assert policy.startswith("default-src 'none'")


def test_hidden_characters_are_made_visible(samples: Path):
    html = render_html_report(scan(samples / "poisoned-notes"))
    assert not re.search("[\U000e0000-\U000e007f]", html)
    assert "hidden characters" in html


def test_a_partial_scan_does_not_claim_more_than_it_checked(samples: Path):
    partial = render_html_report(scan(samples / "unit-converter"))
    assert "Secrets and dependencies were not checked" in partial
    assert "Supply chain" not in partial
    complete = render_html_report(scan(samples / "unit-converter", ScanOptions(full=True)))
    assert "the code does what its description says" in complete


def test_portfolio_score_matches_its_verdict(samples: Path):
    html = render_html_report(scan(samples, ScanOptions(full=True)))
    assert "lowest trust score" in html
    assert "in the dangerous band" in html


def test_benchmark_escapes_and_lists_failures(samples: Path):
    reports = scan(samples, ScanOptions(full=True)).repositories
    reports[0].name = ATTACK
    page = Inventory(render_benchmark_report(reports, [("https://github.com/x/y", ATTACK)]))
    assert page.unbalanced == [] and page.open == []
    assert not [tag for tag, _ in page.tags if tag == "img"]


def test_demo_projects_have_the_documented_verdicts(samples: Path):
    verdicts = {r.name: r.verdict for r in scan(samples, ScanOptions(full=True)).repositories}
    assert verdicts == {"poisoned-notes": "DANGEROUS", "unsafe-mcp-server": "DANGEROUS", "unit-converter": "SAFE"}
