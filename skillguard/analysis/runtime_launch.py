"""Work out how to install and start a tool inside the sandbox."""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path

from skillguard.core.repository_discovery import package_entry_points

WORKSPACE = "/workspace"
# Written into the disposable copy when dependencies come from a wheel.
WHEEL_REQUIREMENTS = ".sg-requirements.txt"
# Where the sandbox sees the pip that SkillGuard's own environment uses.
PIP_MOUNT = "/run/skillguard/pip"


class LaunchError(ValueError):
    """There is nothing this sandbox knows how to start; the text is for the user."""


@dataclass(frozen=True)
class LaunchPlan:
    """Commands as seen from inside the sandbox."""

    kind: str  # "python" or "node"
    command: list[str]
    entrypoint: str
    install: list[list[str]] = field(default_factory=list)


def plan_launch(target: Path, root: Path) -> LaunchPlan:
    """Choose an entry point for a project, or raise :class:`LaunchError`."""
    if target.is_file():
        if target.suffix.lower() == ".py":
            return _python_plan(target.relative_to(root).as_posix(), root)
        if target.suffix.lower() in {".js", ".mjs", ".cjs"}:
            return LaunchPlan("node", [_node(), f"{WORKSPACE}/{target.relative_to(root).as_posix()}"], target.name)
        raise LaunchError("Runtime verification supports Python and JavaScript files")

    wheel = _wheel_plan(root)
    if wheel:
        return wheel
    node = _node_plan(root)
    if node:
        return node
    entry = _python_entry(root)
    if entry:
        return _python_plan(entry, root)
    raise LaunchError("No Python or Node.js entry point found")


# ------------------------------------------------------------------------- Python


def _python_plan(entry: str, root: Path) -> LaunchPlan:
    manifest = python_manifest(root)
    install = [_pip(manifest)] if manifest else []
    return LaunchPlan("python", [python_command(), f"{WORKSPACE}/{entry}"], entry, install)


def python_command() -> str:
    """The interpreter behind the current one, without its virtual environment.

    SkillGuard usually runs in a virtual environment. That folder is not mounted
    in the sandbox: a link in it would dangle, and the tool under test could
    import SkillGuard's packages in place of the ones it forgot to declare.
    """
    return str(Path(getattr(sys, "_base_executable", None) or sys.executable).resolve())


def pip_folder() -> Path | None:
    """pip as installed next to SkillGuard; it can live far from the interpreter."""
    spec = importlib.util.find_spec("pip")
    return Path(spec.origin).resolve().parent if spec and spec.origin else None


def _pip(arguments: list[str]) -> list[str]:
    if pip_folder():
        pip = [PIP_MOUNT]
    else:
        # Environments made by uv have no pip, but Python itself carries a copy.
        spec = importlib.util.find_spec("ensurepip")
        bundled = sorted(Path(spec.origin).resolve().parent.glob("_bundled/pip-*.whl")) if spec and spec.origin else []
        pip = [f"{bundled[-1]}/pip"] if bundled else ["-m", "pip"]
    return [python_command(), *pip, "install", "--no-cache-dir", "--disable-pip-version-check", "--target", f"{WORKSPACE}/.deps", *arguments]


def python_manifest(root: Path) -> list[str] | None:
    """pip arguments that install what the project declares."""
    if (root / "requirements.txt").exists():
        return ["-r", f"{WORKSPACE}/requirements.txt"]
    if (root / "pyproject.toml").exists() or (root / "setup.py").exists():
        return [WORKSPACE]
    for requirements in sorted(root.rglob("requirements.txt")):
        if ".git" not in requirements.parts:
            return ["-r", f"{WORKSPACE}/{requirements.relative_to(root).as_posix()}"]
    for project in sorted(root.rglob("pyproject.toml")):
        if ".git" not in project.parts:
            folder = project.parent.relative_to(root).as_posix()
            return [f"{WORKSPACE}/{folder}" if folder != "." else WORKSPACE]
    return None


def _python_entry(root: Path) -> str | None:
    skipped = {".git", "__pycache__", "node_modules", ".venv", "venv"}
    files = [path for path in sorted(root.rglob("*.py")) if not skipped & set(path.relative_to(root).parts)]

    def shown(path: Path) -> str:
        return path.relative_to(root).as_posix().lower()

    names = ("server.py", "main.py", "app.py")
    candidates = [root / name for name in names if (root / name).is_file()]
    candidates += [path for name in names for path in files if path.name == name]
    ordinary = [path for path in files if "test" not in path.name.lower()]
    candidates += [path for path in ordinary if "client" not in shown(path) and ("server" in shown(path) or "mcp" in shown(path))]
    candidates += [path for path in ordinary if "client" not in shown(path)]
    candidates += ordinary
    return candidates[0].relative_to(root).as_posix() if candidates else None


def _wheel_plan(root: Path) -> LaunchPlan | None:
    """Start the console script of an unpacked wheel, as pip would install it."""
    metadata = next(iter(sorted(root.glob("*.dist-info"))), None)
    if metadata is None:
        return None
    try:
        text = (metadata / "entry_points.txt").read_text(encoding="utf-8", errors="ignore")
    except OSError:
        raise LaunchError("The package has no command to start") from None
    section = re.search(r"\[console_scripts\]\s*\n(.*?)(?:\n\[|\Z)", text, re.S)
    script = re.search(r"^\s*([\w.-]+)\s*=\s*([\w.]+)\s*:\s*([\w.]+)", section.group(1), re.M) if section else None
    if script is None:
        raise LaunchError("The package has no command to start")
    name, module, function = script.groups()
    code = f"import sys; sys.argv = [{name!r}]; from {module} import {function.split('.')[0]}; sys.exit({function}())"
    return LaunchPlan("python", [python_command(), "-c", code], f"{name} ({module})", [_pip(["-r", f"{WORKSPACE}/{WHEEL_REQUIREMENTS}"])])


def wheel_requirements(root: Path) -> str | None:
    """Requirements of an unpacked wheel, without the ones of optional extras."""
    metadata = next(iter(sorted(root.glob("*.dist-info/METADATA"))), None)
    if metadata is None:
        return None
    headers = metadata.read_text(encoding="utf-8", errors="ignore").partition("\n\n")[0]
    found = re.findall(r"^Requires-Dist:\s*(.+)$", headers, re.M)
    return "\n".join(item.strip() for item in found if "extra ==" not in item) + "\n"


# ------------------------------------------------------------------------ Node.js


def _node() -> str:
    node = shutil.which("node")
    if not node:
        raise LaunchError("Node.js is needed to run this project and is not installed")
    return str(Path(node).resolve())


def _npm(*arguments: str) -> list[str]:
    npm = shutil.which("npm")
    if not npm:
        raise LaunchError("npm is needed to run this project and is not installed")
    # npm is itself a Node.js script. Naming both avoids a PATH lookup.
    return [_node(), str(Path(npm).resolve()), *arguments, "--no-audit", "--no-fund", "--no-update-notifier"]


def _node_plan(root: Path) -> LaunchPlan | None:
    try:
        data = json.loads((root / "package.json").read_text(encoding="utf-8", errors="ignore"))
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None

    # A server is started through its command; "main" is for importing it.
    entries = package_entry_points({"main": data.get("bin")}) + package_entry_points(data)
    present = next((entry for entry in entries if (root / entry).is_file()), None)
    scripts = data.get("scripts") if isinstance(data.get("scripts"), dict) else {}
    has_dependencies = any(data.get(key) for key in ("dependencies", "devDependencies", "optionalDependencies"))
    if present:
        # Install scripts are skipped: they were judged statically, and the run
        # that follows is the one being observed.
        install = [_npm("install", "--omit=dev", "--ignore-scripts")] if has_dependencies else []
        return LaunchPlan("node", [_node(), f"{WORKSPACE}/{present}"], present, install)
    if entries and "build" in scripts:
        install = [_npm("install", "--ignore-scripts"), _npm("run", "build")]
        return LaunchPlan("node", [_node(), f"{WORKSPACE}/{entries[0]}"], entries[0], install)
    plain = next((name for name in ("server.js", "index.js", "server.mjs", "index.mjs", "src/index.js") if (root / name).is_file()), None)
    if plain:
        return LaunchPlan("node", [_node(), f"{WORKSPACE}/{plain}"], plain, [_npm("install", "--omit=dev", "--ignore-scripts")] if has_dependencies else [])
    return None
