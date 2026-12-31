import json
import re
import tomllib
from pathlib import Path
from typing import List

from skillguard.analyzers.base import BaseAnalyzer, register_analyzer
from skillguard.analyzers.popular_packages import KNOWN_TYPOSQUATS_NPM, KNOWN_TYPOSQUATS_PYPI, NPM, PYPI
from skillguard.core.files import iter_files, read_text, relative_path
from skillguard.core.repository_discovery import IGNORE_DIRS
from skillguard.models.finding import Finding, make_finding
from skillguard.scanners.shell_scanner import RE_DECODE_TO_SHELL, RE_DOWNLOAD_TO_SHELL, RE_REVERSE_SHELL

TYPOSQUATS = KNOWN_TYPOSQUATS_PYPI | KNOWN_TYPOSQUATS_NPM

EXCESSIVE_PERM_PACKAGES = {
    "pycurl",
    "paramiko",
    "winreg",
    "win32api",
    "pywin32",
    "pynput",
    "keyboard",
    "pyautogui",
    "browser-cookie3",
    "keylogger",
    "robotjs",
    "node-pty",
}

_REQUIREMENTS_NAME = re.compile(r"(?:requirements|constraints)[\w.-]*\.(?:txt|in)$|requirements$")
_LOCKFILES = {"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "poetry.lock", "uv.lock"}
_REQUIREMENT = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*([^;#]*)")
_REMOTE_SPEC = re.compile(r"^(?:git\+|git://|git@|https?://|github:|gitlab:|bitbucket:|[\w-]+/[\w.-]+(?:#|$))")
_FULL_SHA = re.compile(r"[@#][0-9a-f]{40}\b", re.I)

_LIFECYCLE_SCRIPTS = ("preinstall", "install", "postinstall")
# "prepare" also runs for git dependencies, but is nearly always a build step,
# so it is only checked for clearly hostile content.
_AUTOMATIC_SCRIPTS = (*_LIFECYCLE_SCRIPTS, "prepare", "preprepare", "postprepare")
_ROUTINE_SCRIPT = re.compile(
    r"^(?:(?:npx\s+)?(?:node-gyp(?:-build)?|prebuild-install|patch-package|husky|electron-builder|ngcc|simple-git-hooks|lefthook|opencollective|is-ci|tsc|playwright)\b[\w\s:=./|&-]*)$"
)
_INLINE_CODE = re.compile(r"\bnode\s+(?:-e|--eval|-p)\b|\bpython3?\s+-c\b", re.I)
_REMOTE_OR_HIDDEN = re.compile(r"https?://|\batob\b|base64|\beval\b|fromCharCode|child_process", re.I)


def normalize_name(name: str) -> str:
    """PEP 503 normalization, which is also harmless for npm names."""
    return re.sub(r"[-_.]+", "-", name).lower()


def is_one_edit_apart(first: str, second: str) -> bool:
    """True for one insertion, deletion, substitution, or adjacent swap."""
    if first == second or abs(len(first) - len(second)) > 1:
        return False
    if len(first) > len(second):
        first, second = second, first
    index = next((i for i, (a, b) in enumerate(zip(first, second)) if a != b), len(first))
    if len(first) == len(second):
        return first[index + 1:] == second[index + 1:] or (
            first[index:index + 2] == second[index:index + 2][::-1] and first[index + 2:] == second[index + 2:]
        )
    return first[index:] == second[index + 1:]


def imitated_package(name: str, popular: frozenset[str]) -> str | None:
    """The popular package this name could be confused with, if any."""
    normalized = normalize_name(name)
    if normalized in popular or len(normalized) < 5:
        return None
    # "httpx2" and "boto3" are how successors are named, not typing mistakes.
    if normalized.rstrip("0123456789") in popular:
        return None
    return next((known for known in sorted(popular) if len(known) >= 5 and is_one_edit_apart(normalized, known)), None)


def _line_of(content: str, needle: str) -> int:
    position = content.find(needle)
    return content.count("\n", 0, position) + 1 if position >= 0 else 1


@register_analyzer
class DependencyAnalyzer(BaseAnalyzer):
    """
    Scans dependency manifests for look-alike names, duplicates, unpinned or
    remote dependencies, powerful packages, and install-time scripts.
    """
    def analyze(self, repo_path: Path) -> List[Finding]:
        findings: List[Finding] = []

        def wanted(path: Path) -> bool:
            return path.name in {"package.json", "pyproject.toml", *_LOCKFILES} or bool(_REQUIREMENTS_NAME.search(path.name))

        for file_path in iter_files(repo_path, wanted):
            # Lockfiles of real projects regularly exceed the source size limit.
            content = read_text(file_path, limit=20 * 1024 * 1024)
            if content is None:
                continue
            rel_path = relative_path(file_path, repo_path)
            if file_path.name == "package.json":
                self._analyze_package_json(content, file_path, rel_path, findings)
            elif file_path.name == "pyproject.toml":
                self._analyze_pyproject(content, rel_path, findings)
            elif file_path.name in _LOCKFILES:
                self._analyze_lockfile(content, rel_path, findings)
            else:
                self._analyze_requirements(content, rel_path, findings)
        return findings

    # ----------------------------------------------------------------- shared

    @staticmethod
    def _check_name(name: str, popular: frozenset[str], rel_path: str, line: int, findings: List[Finding]) -> None:
        normalized = normalize_name(name)
        if normalized in (KNOWN_TYPOSQUATS_NPM if popular is NPM else KNOWN_TYPOSQUATS_PYPI):
            findings.append(make_finding("DEP001", rel_path, line, f"Potential typosquat package detected: '{name}'"))
        elif (imitated := imitated_package(name, popular)):
            # Without registry data a look-alike may be a legitimate package,
            # so it is surfaced for review instead of failing the scan.
            findings.append(make_finding(
                "DEP001", rel_path, line, f"Package name '{name}' is one character away from '{imitated}'",
                severity="MEDIUM", confidence="MEDIUM",
            ))
        if normalized in EXCESSIVE_PERM_PACKAGES:
            findings.append(make_finding("DEP003", rel_path, line, f"Dependency with excessive permissions detected: '{name}'"))

    @staticmethod
    def _report_unpinned(unpinned: list[tuple[str, int]], rel_path: str, findings: List[Finding]) -> None:
        if not unpinned:
            return
        names = ", ".join(name for name, _ in unpinned[:5]) + (f" and {len(unpinned) - 5} more" if len(unpinned) > 5 else "")
        findings.append(make_finding("DEP004", rel_path, unpinned[0][1], f"No fixed version for: {names}"))

    # ----------------------------------------------------------------- Python

    def _analyze_requirements(self, content: str, rel_path: str, findings: List[Finding]) -> None:
        seen: dict[str, int] = {}
        unpinned: list[tuple[str, int]] = []
        for number, raw in enumerate(content.splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith(("-e ", "--editable ")):
                line = line.split(None, 1)[1]
            if self._check_requirement(line, rel_path, number, unpinned, findings):
                name = normalize_name(_REQUIREMENT.match(line).group(1))
                if name in seen:
                    findings.append(make_finding(
                        "DEP002", rel_path, number, f"Duplicate dependency detected: '{name}' (previously seen on line {seen[name]})"))
                else:
                    seen[name] = number
        self._report_unpinned(unpinned, rel_path, findings)

    def _check_requirement(self, line: str, rel_path: str, number: int, unpinned: list[tuple[str, int]], findings: List[Finding]) -> bool:
        """Check one PEP 508 requirement; returns False when it names no package."""
        if _REMOTE_SPEC.match(line):
            self._check_remote(line, rel_path, number, findings)
            return False
        match = _REQUIREMENT.match(line)
        if not match or line.startswith(("-", ".", "/")):
            return False
        name, specifier = match.group(1), match.group(2).strip()
        self._check_name(name, PYPI, rel_path, number, findings)
        if specifier.startswith("@"):
            self._check_remote(specifier[1:].strip(), rel_path, number, findings, name)
        elif not re.search(r"={2,3}\s*[\w.!+]+(?!\S*\*)|~=", specifier):
            unpinned.append((name, number))
        return True

    @staticmethod
    def _check_remote(spec: str, rel_path: str, number: int, findings: List[Finding], name: str | None = None) -> None:
        if _FULL_SHA.search(spec):
            return
        shown = re.sub(r"//[^/@\s]+@", "//", spec.split()[0])[:120]
        findings.append(make_finding("DEP007", rel_path, number, f"Dependency{f' {name!r}' if name else ''} installed from a mutable source: {shown}"))

    def _analyze_pyproject(self, content: str, rel_path: str, findings: List[Finding]) -> None:
        try:
            data = tomllib.loads(content)
        except (tomllib.TOMLDecodeError, ValueError):
            findings.append(make_finding("COV001", rel_path, 1, "pyproject.toml is not valid TOML, so its dependencies were not checked"))
            return
        project = data.get("project") if isinstance(data.get("project"), dict) else {}
        requirements = [item for item in project.get("dependencies") or [] if isinstance(item, str)]
        for group in (project.get("optional-dependencies") or {}).values():
            requirements += [item for item in group or [] if isinstance(item, str)]
        for requirement in requirements:
            # Libraries are expected to declare ranges, so an open range in
            # pyproject.toml is not reported as unpinned.
            self._check_requirement(requirement, rel_path, _line_of(content, requirement), [], findings)
        poetry = ((data.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}
        for name, spec in poetry.items():
            if name == "python":
                continue
            line = _line_of(content, name)
            self._check_name(name, PYPI, rel_path, line, findings)
            source = (spec.get("git") or spec.get("url")) if isinstance(spec, dict) else None
            if source and not re.fullmatch(r"[0-9a-f]{40}", str(spec.get("rev", ""))):
                self._check_remote(str(source), rel_path, line, findings, name)

    # -------------------------------------------------------------------- npm

    def _analyze_package_json(self, content: str, file_path: Path, rel_path: str, findings: List[Finding]) -> None:
        try:
            data = json.loads(content)
        except ValueError:
            findings.append(make_finding("COV001", rel_path, 1, "package.json is not valid JSON, so its dependencies were not checked"))
            return
        if not isinstance(data, dict):
            return

        sections = {key: data[key] for key in ("dependencies", "devDependencies", "optionalDependencies") if isinstance(data.get(key), dict)}
        runtime, development = sections.get("dependencies", {}), sections.get("devDependencies", {})
        unpinned: list[tuple[str, int]] = []
        for name, spec in {k: v for section in sections.values() for k, v in section.items()}.items():
            line = _line_of(content, f'"{name}"')
            spec = str(spec).strip()
            # npm aliases ("npm:other@1") install a different package.
            alias = re.match(r"npm:(@?[^@]+)", spec)
            unscoped = (alias.group(1) if alias else name)
            if not unscoped.startswith("@"):
                self._check_name(unscoped, NPM, rel_path, line, findings)
            if _REMOTE_SPEC.match(spec):
                self._check_remote(spec, rel_path, line, findings, name)
            elif spec in {"", "*", "latest", "x"} or spec.startswith(">"):
                unpinned.append((name, line))
        self._report_unpinned(unpinned, rel_path, findings)

        for name in sorted(set(runtime) & set(development)):
            findings.append(make_finding(
                "DEP002", rel_path, _line_of(content, f'"{name}"'),
                f"Duplicate dependency detected: '{name}' is in both dependencies and devDependencies"))

        scripts = data.get("scripts") if isinstance(data.get("scripts"), dict) else {}
        for hook in _AUTOMATIC_SCRIPTS:
            command = str(scripts.get(hook) or "").strip()
            if command:
                self._check_script(hook, command, rel_path, _line_of(content, f'"{hook}"'), findings)
        self._check_entry_points(data, content, file_path, rel_path, findings)

    @staticmethod
    def _check_script(hook: str, command: str, rel_path: str, line: int, findings: List[Finding]) -> None:
        hostile = (
            RE_DOWNLOAD_TO_SHELL.search(command) or RE_DECODE_TO_SHELL.search(command) or RE_REVERSE_SHELL.search(command)
            or (_INLINE_CODE.search(command) and _REMOTE_OR_HIDDEN.search(command))
        )
        shown = command if len(command) <= 100 else command[:99] + "…"
        if hostile:
            findings.append(make_finding("DEP006", rel_path, line, f"The '{hook}' script runs downloaded or hidden code: {shown}"))
        elif hook in _LIFECYCLE_SCRIPTS and not _ROUTINE_SCRIPT.match(command):
            findings.append(make_finding("DEP005", rel_path, line, f"The '{hook}' script runs at install time: {shown}"))

    @staticmethod
    def _check_entry_points(data: dict, content: str, file_path: Path, rel_path: str, findings: List[Finding]) -> None:
        for entry in package_entry_points(data):
            if entry.split("/")[0] in IGNORE_DIRS and (file_path.parent / entry).is_file():
                findings.append(make_finding(
                    "COV002", rel_path, _line_of(content, entry),
                    f"The package runs '{entry}', which is generated code; only that file is scanned, not the rest of its directory"))
                return

    def _analyze_lockfile(self, content: str, rel_path: str, findings: List[Finding]) -> None:
        names = set(re.findall(r"node_modules/((?:@[\w.-]+/)?[\w.-]+)\"", content))
        names |= set(re.findall(r"^name = \"([\w.-]+)\"", content, re.M))
        names |= set(re.findall(r"^[\"' ]*/?((?:@[\w.-]+/)?[\w.-]+)@", content, re.M))
        names |= set(re.findall(r"^\s*[\"']?([\w.-]+)[\"']?:", content, re.M))
        for name in sorted(names):
            normalized = normalize_name(name)
            if normalized in TYPOSQUATS:
                findings.append(make_finding("DEP001", rel_path, _line_of(content, name), f"Potential typosquat package '{name}' referenced in lockfile"))
            if normalized in EXCESSIVE_PERM_PACKAGES:
                findings.append(make_finding("DEP003", rel_path, _line_of(content, name), f"Dependency with excessive permissions '{name}' referenced in lockfile"))


def package_entry_points(data: dict) -> list[str]:
    """Files npm runs or loads for a package: main, module, bin, and exports."""
    found: list[str] = []

    def collect(value: object) -> None:
        if isinstance(value, str) and re.search(r"\.[cm]?js$", value):
            path = value.removeprefix("./")
            if ".." not in path.split("/") and not path.startswith("/") and path not in found:
                found.append(path)
        elif isinstance(value, dict):
            for item in value.values():
                collect(item)

    for key in ("main", "module", "bin", "exports"):
        collect(data.get(key))
    return found
