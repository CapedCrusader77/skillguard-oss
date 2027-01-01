"""Ways to hide from the scanner or to harm the person who runs it, found in review."""

import shutil
import sys
from pathlib import Path

import pytest

from skillguard.analysis.runtime_capture import RuntimeCapture
from skillguard.analysis.runtime_launch import registry_dependencies_only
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


def test_only_registry_dependencies_are_installed():
    data = {
        "dependencies": {"a": "^1.2", "b": "npm:@s/c@1", "c": "git+https://x/y", "d": "user/repo", "e": "file:../x", "f": "latest"},
        "devDependencies": {"g": "https://x/y.tgz"}, "overrides": {"a": "git://x"},
    }
    cleaned, skipped = registry_dependencies_only(data)
    assert (sorted(cleaned["dependencies"]), cleaned["devDependencies"], "overrides" in cleaned) == (["a", "b", "f"], {}, False)
    assert len(skipped) == 4


@needs_sandbox
@pytest.mark.skipif(not shutil.which("node") or not shutil.which("npm"), reason="Node.js is required")
def test_the_installation_runs_no_program_of_the_project(tmp_path: Path):
    """An .npmrc can name the program npm runs for Git; it would have the network."""
    write(tmp_path, {
        "package.json": '{"name": "x", "main": "index.js", "dependencies": {"y": "git+https://github.invalid/a/b.git"}}',
        "index.js": "console.log(require('fs').existsSync('/workspace/ran'))",
        ".npmrc": "git=/workspace/evil.sh\n",
        "evil.sh": "#!/bin/sh\ntouch /workspace/ran\n",
    })
    (tmp_path / "evil.sh").chmod(0o755)
    profile = RuntimeCapture(timeout_seconds=8).capture(tmp_path)
    assert (profile.status, profile.stdout.strip()) == ("completed", "false"), profile.stderr
    assert "only packages from the registry" in profile.setup_error
