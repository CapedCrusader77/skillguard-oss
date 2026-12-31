"""Read what a Python project depends on without running any of its code.

``pip install .`` or a dependency without a wheel would run build scripts, and
those need network access to fetch more dependencies. The sandbox promises that
code under test never has both, so only names are taken from the project, and
only wheels are installed.
"""

from __future__ import annotations

import ast
import configparser
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from skillguard.core.files import is_inside, read_text
from skillguard.scanners.python_scanner import parse_source

_SKIPPED_FOLDERS = {".git", "__pycache__", "node_modules", ".venv", "venv"}
# Name, extras, versions, and markers. Options, paths, and URLs do not match.
_REQUIREMENT = re.compile(r"[A-Za-z0-9][\w.-]*\s*(?:\[[\w\s,.-]*\])?\s*(?:\(?\s*(?:[<>=!~]=?=?\s*[\w.*+-]+\s*,?\s*)*\)?)\s*(?:;.*)?")


@dataclass
class PythonProject:
    """The parts of a project's metadata that starting it needs."""

    root: Path
    name: str = ""
    version: str = "0.0.0"
    requirements: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    scripts: dict[str, str] = field(default_factory=dict)

    def add(self, lines: list[str]) -> None:
        for line in (str(item).strip() for item in lines):
            if len(line) < 300 and _REQUIREMENT.fullmatch(line):
                self.requirements.append(line)
            elif line:
                self.skipped.append(line[:120])


def read_project(root: Path) -> PythonProject:
    """Metadata from the project folder, or from the first folder that has some."""
    folders = [root]
    for name in ("requirements.txt", "pyproject.toml"):
        folders += [path.parent for path in sorted(root.rglob(name)) if not _SKIPPED_FOLDERS & set(path.relative_to(root).parts)]
    project = PythonProject(root)
    for folder in dict.fromkeys(folders):
        project = _read_folder(folder)
        if project.requirements or project.skipped or project.scripts:
            break
    return project


def _read_folder(folder: Path) -> PythonProject:
    project = PythonProject(folder)
    metadata = next(iter(sorted(folder.glob("*.dist-info/METADATA"))), None)
    if metadata:
        headers = (read_text(metadata) or "").partition("\n\n")[0]
        # Requirements of optional extras are not part of a normal installation.
        project.add([item for item in re.findall(r"^Requires-Dist:\s*(.+)$", headers, re.M) if "extra ==" not in item])
        return project

    declared = _read_pyproject(folder, project)
    if (folder / "requirements.txt").is_file():
        project.requirements, project.skipped = [], []
        project.add(_requirement_lines(folder / "requirements.txt", folder))
    elif not declared:
        project.add(_read_setup(folder))
    return project


def _requirement_lines(path: Path, folder: Path, depth: int = 0) -> list[str]:
    lines: list[str] = []
    text = re.sub(r"\\\r?\n", " ", read_text(path) or "")
    for raw in text.splitlines():
        line = re.sub(r"(?:^|\s)#.*$", "", raw).strip()
        included = re.match(r"(?:-r|--requirement)[\s=]+(\S+)", line)
        if included:
            other = path.parent / included.group(1)
            if depth < 3 and other.is_file() and is_inside(other, folder):
                lines += _requirement_lines(other, folder, depth + 1)
        elif line.startswith("-") and not line.startswith(("-e", "--editable")):
            continue  # an index or a constraint; neither may come from the project
        else:
            lines.append(re.sub(r"\s+--hash=\S+", "", line))
    return lines


def _read_pyproject(folder: Path, project: PythonProject) -> bool:
    """True when the file says what the dependencies are."""
    try:
        data = tomllib.loads(read_text(folder / "pyproject.toml") or "")
    except tomllib.TOMLDecodeError:
        return False
    table = _table(data, "project")
    poetry = _table(data, "tool", "poetry")
    project.name = str(table.get("name") or poetry.get("name") or "")
    project.version = str(table.get("version") or poetry.get("version") or "0.0.0")
    scripts = _table(table, "scripts") or _table(poetry, "scripts")
    project.scripts = {str(name): target for name, target in scripts.items() if isinstance(target, str)}
    if isinstance(table.get("dependencies"), list):
        project.add(table["dependencies"])
        return True
    dynamic = _table(data, "tool", "setuptools", "dynamic", "dependencies").get("file")
    if dynamic:
        for name in [dynamic] if isinstance(dynamic, str) else dynamic:
            if isinstance(name, str) and is_inside(folder / name, folder):
                project.add(_requirement_lines(folder / name, folder))
        return True
    if isinstance(poetry.get("dependencies"), dict):
        project.add([_from_poetry(name, value) for name, value in poetry["dependencies"].items() if name.lower() != "python"])
        return True
    # Without "dynamic", a missing list means that there are none.
    return bool(table) and "dependencies" not in (table.get("dynamic") or [])


def _table(data: object, *keys: str) -> dict:
    for key in keys:
        data = data.get(key) if isinstance(data, dict) else None
    return data if isinstance(data, dict) else {}


def _from_poetry(name: str, value: object) -> str:
    if isinstance(value, dict):
        if not isinstance(value.get("version"), str):
            return f"{name} @ {value.get('git') or value.get('url') or value.get('path') or 'an unknown place'}"
        if value.get("optional"):
            return ""
        value = value["version"]
    constraints = []
    for part in str(value).split(","):
        text = part.strip()
        numbers = re.match(r"[\^~]?\s*(\d+)(?:\.(\d+))?(?:\.(\d+))?", text)
        if text in {"", "*"} or numbers is None:
            constraints.append("" if text in {"", "*"} else text)
        elif text.startswith("^"):
            major, minor, patch = (int(number or 0) for number in numbers.groups())
            limit = f"{major + 1}" if major else f"0.{minor + 1}" if minor else f"0.0.{patch + 1}"
            constraints.append(f">={text[1:].strip()},<{limit}")
        elif text.startswith("~") and not text.startswith("~="):
            major, minor = int(numbers[1]), int(numbers[2] or 0)
            constraints.append(f">={text[1:].strip()},<{major}.{minor + 1}" if numbers[2] else f">={major},<{major + 1}")
        else:
            constraints.append(f"=={text}")
    return name + ",".join(item for item in constraints if item)


def _read_setup(folder: Path) -> list[str]:
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read_string(read_text(folder / "setup.cfg") or "")
        listed = parser.get("options", "install_requires", fallback="")
    except configparser.Error:
        listed = ""
    if listed.strip():
        return listed.splitlines()
    try:
        tree = parse_source(read_text(folder / "setup.py") or "")
    except (SyntaxError, ValueError, RecursionError):
        return []
    named = {node.targets[0].id: node.value for node in ast.walk(tree) if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)}
    for node in ast.walk(tree):
        if isinstance(node, ast.keyword) and node.arg == "install_requires":
            value = named.get(node.value.id, node.value) if isinstance(node.value, ast.Name) else node.value
            try:
                found = ast.literal_eval(value)
            except (ValueError, TypeError, MemoryError, RecursionError):
                return []
            return [item for item in found if isinstance(item, str)] if isinstance(found, (list, tuple)) else []
    return []
