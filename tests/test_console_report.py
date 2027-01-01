"""What people see in the terminal and in pull request comments."""

import io
from pathlib import Path

import pytest
from rich.console import Console

from skillguard.engine import ScanOptions, scan
from skillguard.reports.console_report import print_report
from skillguard.reports.markdown_report import render_markdown

SAMPLES = Path(__file__).parents[1] / "demo" / "samples"


def rendered(report, *, width: int = 80, encoding: str = "utf-8") -> str:
    stream = io.TextIOWrapper(io.BytesIO(), encoding=encoding)
    print_report(Console(file=stream, width=width, no_color=True), report)
    stream.flush()
    return stream.buffer.getvalue().decode(encoding)


@pytest.fixture(scope="module")
def portfolio():
    return scan(SAMPLES, ScanOptions(full=True))


@pytest.mark.parametrize("width", [40, 80, 160])
def test_messages_wrap_under_their_finding(portfolio, width):
    lines = rendered(portfolio, width=width).splitlines()
    start = next(i for i, line in enumerate(lines) if "TNT002" in line)
    assert "server.py:20" in lines[start]
    assert lines[start + 1].startswith(" " * 14 + "A tool argument")
    assert all(len(line) <= width for line in lines if not line.lstrip().startswith(("CRITICAL", "HIGH", "What a rule")))


def test_the_weakest_project_sets_the_meter(portfolio):
    text = rendered(portfolio)
    assert "DANGEROUS   " + "\u2500" * 24 + "  lowest trust 0, average" in text
    assert "unit-converter      Safe          100" in text
    # A project with nothing to report appears in the overview only.
    assert text.count("unit-converter") == 1


def test_one_clean_project():
    text = rendered(scan(SAMPLES / "unit-converter", ScanOptions(full=True)))
    assert " SAFE   " + "\u2501" * 24 + "  trust 100 of 100" in text
    assert "No high or critical findings." in text and "Not covered" not in text


def test_terminals_without_unicode(portfolio):
    assert "#" * 24 in rendered(scan(SAMPLES / "unit-converter"), encoding="ascii")
    assert "TNT002" in rendered(portfolio, encoding="ascii")


def test_markdown_names_the_project_of_each_finding(portfolio):
    text = render_markdown(portfolio.model_dump(mode="json"))
    assert "| `poisoned-notes/SKILL.md:10` |" in text and "| `unit-converter` | ✅ Safe | 100 | 0 | 0 |" in text
    assert "How to fix these" in text and "**TNT002** Tool argument reaches a shell or interpreter." in text
