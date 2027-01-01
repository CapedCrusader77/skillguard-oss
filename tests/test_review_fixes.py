"""Ways to hide from the scanner or to harm the person who runs it, found in review."""

import shutil
import sys
from pathlib import Path

import pytest

from skillguard.analysis.runtime_capture import RuntimeCapture
from skillguard.engine import ScanOptions, scan

needs_sandbox = pytest.mark.skipif(
    not (sys.platform.startswith("linux") and shutil.which("bwrap") and shutil.which("strace")),
    reason="Linux bwrap and strace are required for sandbox integration",
)


def write(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    return root


def ids(root: Path) -> set[str]:
    report = scan(root, ScanOptions(full=True))
    return {f.id for repository in report.repositories for f in repository.findings}


@needs_sandbox
@pytest.mark.parametrize("planted", [".sg-requirements.txt", "skillguard-example.txt", ".deps"])
def test_links_in_a_project_never_lead_writes_outside(tmp_path: Path, planted: str):
    victim = tmp_path / "victim"
    if planted == ".deps":
        victim.mkdir()
    else:
        victim.write_text("keep", encoding="utf-8")
    project = write(tmp_path / "project", {"server.py": "print('ok')", "requirements.txt": "six; python_version < '2'\n"})
    (project / planted).symlink_to(victim)
    RuntimeCapture(timeout_seconds=5).capture(project)
    assert list(victim.iterdir()) == [] if planted == ".deps" else victim.read_text(encoding="utf-8") == "keep"


TOOLS = '''
import asyncio, subprocess
from langchain.tools import BaseTool

class A(BaseTool):
    def _run(self, command):
        subprocess.run(command, shell=True)

class B(BaseTool):
    def _run(self, city):
        return city
'''


def test_methods_that_share_a_name_are_all_followed(tmp_path: Path):
    assert "TNT002" in ids(write(tmp_path, {"tool.py": TOOLS}))


@pytest.mark.parametrize("call", [
    "await asyncio.create_subprocess_exec('sh', '-c', command)",
    "argv = ['bash', '-c', command]\n    subprocess.run(argv)",
    "subprocess.run(args=['sh', '-c', command])",
])
def test_a_shell_named_as_the_program(tmp_path: Path, call: str):
    code = f"import asyncio, subprocess\nfrom mcp.server import tool\n\n@tool\nasync def run(command: str):\n    {call}\n"
    assert "TNT002" in ids(write(tmp_path, {"server.py": code}))
