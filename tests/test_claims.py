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


@pytest.mark.parametrize("text,network,files", [
    ("A weather tool. It works offline and does not access files.", True, True),
    ("Weather without any internet access. Never modifies files.", True, False),
    ("Weather for a city. The server does not use the network.", True, False),
    ("Weather from an online service.", False, False),
    ("# Weather\nWeather from an online service.\n## Tests\nThey need no network and no file access.\n", False, False),
])
def test_promises_are_held_against_the_code(tmp_path: Path, text: str, network: bool, files: bool):
    (tmp_path / "a.py").write_text("import requests\nrequests.get('https://x.example')\nopen('cache')\n", encoding="utf-8")
    (tmp_path / "README.md").write_text(text, encoding="utf-8")
    mismatches = scan(tmp_path, ScanOptions(trust=True)).repositories[0].evaluation_report.mismatches
    assert ("Undeclared network access" in mismatches) == network
    if files:
        assert "Undeclared filesystem access" in mismatches


@pytest.mark.parametrize("text,state,modes", [
    ("Reads files. Another tool creates notes.", "declared", ["read", "write"]),
    ("A read-only filesystem browser.", "declared", ["read"]),
    ("It never modifies files.", "declared", ["read"]),
    ("It does not read files.", "denied", []),
    ("Shows your profile and capital letters.", "not_declared", []),
    ("Works with files.", "unknown", ["unknown"]),
])
def test_what_the_documentation_says_about_files(tmp_path: Path, text: str, state: str, modes: list[str]):
    (tmp_path / "README.md").write_text(text, encoding="utf-8")
    claim = RuleBasedClaimExtractor().extract_profile(tmp_path).filesystem
    assert (claim.state.value, [mode.value for mode in claim.modes]) == (state, modes)


def test_only_real_paths_limit_file_access(tmp_path: Path):
    text = "<details>\nReads files in ~/notes, ./data/x.csv and /etc/app.conf. Connect to /mcp or http://localhost:80/sse.\n</details>"
    (tmp_path / "README.md").write_text(text, encoding="utf-8")
    assert RuleBasedClaimExtractor().extract_profile(tmp_path).filesystem.resources == ["./data/x.csv", "/etc/app.conf", "~/notes"]


@pytest.mark.parametrize("readme,variable,mismatch,trust", [
    ("Weather tool. Set WEATHER_API_KEY.", "WEATHER_API_KEY", [], 95),
    ("Weather tool. Set WEATHER_API_KEY.", "_API_KEY", [], 95),
    ("Weather tool.", "WEATHER_API_KEY", ["WEATHER_API_KEY"], 85),
    ("Weather tool. Set WEATHER_API_KEY.", "AWS_SECRET_ACCESS_KEY", ["AWS_SECRET_ACCESS_KEY"], 65),
])
def test_keys_of_other_programs_weigh_more(tmp_path: Path, readme: str, variable: str, mismatch: list[str], trust: int):
    (tmp_path / "a.py").write_text(f"import os\nkey = os.environ['{variable}']\n", encoding="utf-8")
    (tmp_path / "README.md").write_text(readme, encoding="utf-8")
    evaluation = scan(tmp_path, ScanOptions(trust=True)).repositories[0].evaluation_report
    assert (evaluation.undocumented_variables, evaluation.trust_score) == (mismatch, trust)


def test_a_committed_key_is_not_something_the_tool_reads(tmp_path: Path):
    (tmp_path / "a.py").write_text("DOCS = 'https://docs.example/x'\nPASSWORD = 'hV8!kd93kfPq2'\n", encoding="utf-8")
    (tmp_path / "README.md").write_text("Reads files in a folder.", encoding="utf-8")
    repository = scan(tmp_path, ScanOptions(full=True)).repositories[0]
    assert "SEC101" in {f.id for f in (*repository.findings, *repository.observations)}
    assert repository.evaluation_report.mismatches == []
