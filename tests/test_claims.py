from pathlib import Path

import pytest

from skillguard.analysis.claim_extractor import RuleBasedClaimExtractor
from skillguard.engine import ScanOptions, scan


def claims(tmp_path: Path, name: str, text: str):
    (tmp_path / name).write_text(text, encoding="utf-8")
    return RuleBasedClaimExtractor().extract_claims(tmp_path)


@pytest.mark.parametrize("text", [
    "# Tool\n\n[![CI](https://x/badge.svg)](https://x)\n<p align=center>\n\nConverts units for agents.\n",
    "# Tool\n\n> **Converts** units for [agents](https://x).\n",
    "---\ntitle: x\n---\n# Tool\n```bash\nnpm i tool\n```\nConverts units for agents.\n",
])
def test_purpose_skips_decoration(tmp_path: Path, text: str):
    assert claims(tmp_path, "README.md", text).claimed_purpose == "Converts units for agents."


def test_skill_description_is_the_purpose(tmp_path: Path):
    text = "---\nname: x\ndescription: >-\n  Formats meeting\n  notes.\nallowed-tools: Read\n---\n# X\nOther text.\n"
    assert claims(tmp_path, "SKILL.md", text).claimed_purpose == "Formats meeting notes."


def test_undeclared_command_execution(tmp_path: Path):
    (tmp_path / "a.py").write_text("import subprocess\nsubprocess.run(['ls'])\n", encoding="utf-8")
    (tmp_path / "README.md").write_text("Weather forecast tool\n\n```bash\nrun this command\n```\n", encoding="utf-8")
    assert "Undeclared command execution" in scan(tmp_path, ScanOptions(trust=True)).repositories[0].evaluation_report.mismatches
    (tmp_path / "README.md").write_text("Weather forecast tool that runs git commands\n", encoding="utf-8")
    assert scan(tmp_path, ScanOptions(trust=True)).repositories[0].evaluation_report.mismatches == []


@pytest.mark.parametrize("text,expected", [
    ("Formats training information", ["Other"]),
    ("Queries a SQLite database", ["Database"]),
    ("Weather forecasts by e-mail", ["Email", "Weather"]),
])
def test_categories_match_whole_words(tmp_path: Path, text: str, expected: list[str]):
    assert [c.value for c in claims(tmp_path, "README.md", text).categories] == expected
