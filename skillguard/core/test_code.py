"""Tell a project's tests from the code that its users run.

Tests start programs and switch off certificate checks all the time, and none of
that happens when an agent uses the tool. They are still scanned, because
nothing stops an author from loading code out of a folder named "tests".
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from pathlib import Path, PurePosixPath

from skillguard.core.files import read_text
from skillguard.core.repository_discovery import declared_entries

_TEST_FOLDERS = {"test", "tests", "__tests__", "spec", "specs", "testdata", "e2e"}
_TEST_NAME = re.compile(r"(?:test_.*|.*_test|conftest)\.py$|.*_test\.go$|.*\.(?:test|spec)\.[cm]?[jt]sx?$|.*_(?:spec|test)\.rb$|.*Tests?\.(?:java|kt|cs|php|swift)$")
_LOADS_TESTS = re.compile(
    r"\b(?:from|import|require|include|require_relative|source|bash|sh|python3?|node|spec_from_file_location|run_path|import_module|__import__)\b[^\n]{0,120}?"
    r"(?:\b(?:tests?|__tests__|specs?|testdata|e2e)\b(?:\s*[./\\\"']|\s+import\b)|\btest_\w+|\bconftest\b)"
)
# Files that start something, besides source code.
_ENTRY_TARGET = re.compile(r"=[ \t]{0,20}[\"']?([A-Za-z_][\w.]{0,200}):[A-Za-z_]")
_LAUNCHERS = {"package.json", "dockerfile", "skill.md", ".mcp.json", "mcp.json", "server.json", "smithery.yaml", "procfile", "makefile"}

# What a tool may do, as opposed to findings that are bad wherever they are.
CAPABILITY_RULES = re.compile(r"CMD(?!301)|EXE00[123]|NET(?!204)|SEC(?:0|102|201|301)|FIL(?!006)|TNT00[234]")


def is_test_file(path: str) -> bool:
    """True for a path, relative to the project, that is part of its tests."""
    parts = PurePosixPath(path.replace("\\", "/"))
    return bool(_TEST_NAME.match(parts.name)) or any(part.lower() in _TEST_FOLDERS for part in parts.parts[:-1])


def tests_are_used(base: Path, files: Iterable[Path]) -> bool:
    """True when code outside the tests loads something from them."""
    candidates = [path for path in files if not is_test_file(_relative(path, base))]
    if base.is_dir():
        candidates += [path for path in base.iterdir() if path.name.lower() in _LAUNCHERS and path.is_file()]
    if base.is_dir() and _declares_tests(base):
        return True
    for path in candidates:
        text = read_text(path) or ""
        if path.name == "package.json":
            text = _without_test_scripts(text)
        if _LOADS_TESTS.search(text):
            return True
    return False


def _declares_tests(base: Path) -> bool:
    """True when a manifest names something in the tests as the program to run."""
    try:
        data = json.loads(read_text(base / "package.json") or "{}")
        if any(is_test_file(entry if "." in entry.rpartition("/")[2] else f"{entry}/index.js") for entry in declared_entries(data)):
            return True
    except (ValueError, AttributeError, RecursionError):
        pass
    manifests = [base / name for name in ("pyproject.toml", "setup.cfg", "setup.py")]
    manifests += sorted(base.glob("*.dist-info/entry_points.txt"))
    for manifest in manifests:
        # "tool = tests.server:main", as script or entry point in any of these files.
        for module in _ENTRY_TARGET.findall(read_text(manifest) or ""):
            if is_test_file(module.replace(".", "/") + ".py"):
                return True
    return False


def _without_test_scripts(text: str) -> str:
    """"npm test" may name the folder of the tests; what a package starts may not."""
    try:
        data = json.loads(text)
        scripts = {name: command for name, command in data["scripts"].items() if not re.match(r"(?:pre|post)?(?:test|lint|check)", name)}
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return text
    return json.dumps({**data, "scripts": scripts})


def _relative(path: Path, base: Path) -> str:
    try:
        return path.relative_to(base).as_posix()
    except ValueError:
        return path.name
