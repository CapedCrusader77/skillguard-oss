import json
import os
import re
from pathlib import Path

IGNORE_DIRS = {
    "node_modules",
    ".git",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    "dist",
    "build",
    ".next",
    "coverage",
    "target",
    "out",
    ".dart_tool",        # Flutter generated tool directory
    ".flutter-plugins",
    # Caches and editor state. Other hidden folders are scanned, because a
    # skill can keep the program it runs in any of them.
    ".cache", ".eggs", ".gradle", ".idea", ".mypy_cache", ".nox", ".nuxt", ".parcel-cache", ".pnpm-store", ".pytest_cache",
    ".ruff_cache", ".svelte-kit", ".terraform", ".tox", ".turbo", ".vs", ".yarn",
}

SUPPORTED_EXTENSIONS = {
    ".py": "Python",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".mts": "TypeScript",
    ".cts": "TypeScript",
    ".dart": "Dart",
    ".sh": "Shell",
    ".bash": "Shell",
    ".zsh": "Shell",
    ".go": "Go",
    ".rs": "Rust",
    ".java": "Java",
    ".kt": "Kotlin",
    ".kts": "Kotlin",
    ".cs": "C#",
    ".rb": "Ruby",
    ".php": "PHP",
    ".swift": "Swift",
}

# "#!/bin/bash", "#!/usr/bin/env -S node --flag"
_SHEBANG = re.compile(rb"#![^\n]{0,150}?(?:/|\s)(bash|sh|zsh|dash|node|python[0-9.]*|ruby|php)(?=\s|$)")
_SHEBANG_LANGUAGES = {b"bash": "Shell", b"sh": "Shell", b"zsh": "Shell", b"dash": "Shell", b"node": "JavaScript", b"python": "Python", b"ruby": "Ruby", b"php": "PHP"}

# Flutter standard structural subdirectories.
# These should never be treated as independent repository roots —
# they are internal parts of a single Flutter project.
FLUTTER_STRUCTURAL_DIRS = {
    "ios",
    "android",
    "lib",
    "test",
    "web",
    "macos",
    "windows",
    "linux",
}

_TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs", "e2e"}

# Build output is normally skipped because its source is scanned instead. A
# published package often contains nothing else, so these are scanned when the
# package's own manifest says that this is the code that runs.
BUILD_DIRS = {"dist", "build", "out", "target"}


def declared_entries(data: dict) -> list[str]:
    """Every path a package.json names as code to run or load, with or without an extension."""
    found: list[str] = []

    def collect(value: object) -> None:
        if isinstance(value, str):
            path = value.removeprefix("./").rstrip("/")
            if path and ".." not in path.split("/") and not path.startswith("/"):
                found.append(path)
        elif isinstance(value, dict):
            for item in value.values():
                collect(item)
        elif isinstance(value, list):
            for item in value:
                collect(item)

    for key in ("main", "module", "bin", "exports"):
        collect(data.get(key))
    return found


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


def _shipped_build_dirs(directory: Path) -> set[str]:
    """Build directories that this package's manifest names as its entry point."""
    try:
        data = json.loads((directory / "package.json").read_text(encoding="utf-8", errors="ignore"))
    except (OSError, ValueError, RecursionError):
        return set()
    if not isinstance(data, dict):
        return set()
    # Node also accepts "dist" and "dist/index" for "dist/index.js".
    return {entry.split("/")[0] for entry in declared_entries(data)} & BUILD_DIRS


def visible_directories(directory: Path, names: list[str], filenames: list[str], hidden: set[str] = frozenset()) -> list[str]:
    """Sub-directories worth scanning, in a stable order."""
    kept = {name for name in names if name not in IGNORE_DIRS or name in hidden}
    if "package.json" in filenames and BUILD_DIRS & set(names):
        kept |= _shipped_build_dirs(directory) & set(names)
    return sorted(kept)


# Files that mark a directory as one project. Without this, a plain checkout
# with src/ and scripts/ was split into two "repositories", and the manifests in
# its root were never analyzed.
PROJECT_MARKERS = {
    "pyproject.toml",
    "setup.py",
    "requirements.txt",
    "package.json",
    "SKILL.md",
    "server.json",
    ".mcp.json",
    "mcp.json",
    "manifest.json",
    "Dockerfile",
    "go.mod",
    "Cargo.toml",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "Gemfile",
    "composer.json",
    "Package.swift",
}


def is_project_root(path: Path) -> bool:
    if not path.is_dir():
        return False
    # The last form is an unpacked wheel.
    return any((path / marker).is_file() for marker in PROJECT_MARKERS) or any(path.glob("*.dist-info/METADATA"))


def discover_language(file_path: Path) -> str | None:
    """The programming language of a file, by its extension or its first line."""
    if file_path.suffix:
        return SUPPORTED_EXTENSIONS.get(file_path.suffix.lower())
    try:
        if not file_path.is_file():
            return None
        with open(file_path, "rb") as handle:
            first = handle.readline(200)
    except OSError:
        return None
    found = _SHEBANG.match(first)
    return _SHEBANG_LANGUAGES[found.group(1).rstrip(b"0123456789.")] if found else None

def detect_flutter_roots(root_path: Path) -> set[Path]:
    """
    Recursively scan root_path for directories containing pubspec.yaml.
    Each such directory is a Flutter/Dart project root and should be
    treated as a single repository regardless of its internal structure.
    """
    flutter_roots: set[Path] = set()
    if root_path.is_file():
        return flutter_roots

    resolved = root_path.resolve()
    for dirpath, dirnames, filenames in os.walk(resolved):
        current = Path(dirpath)
        # Prune ignored dirs from descent
        dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS]
        if "pubspec.yaml" in filenames:
            flutter_roots.add(current)

    return flutter_roots

def _leaves_root(path: Path, root: Path) -> bool:
    """True for a symlink that points outside the scanned directory."""
    if not path.is_symlink():
        return False
    try:
        return not path.resolve().is_relative_to(root)
    except (OSError, RuntimeError):
        return True


def discover_files(root_path: Path) -> tuple[list[Path], set[Path], set[Path]]:
    """
    Recursively discover all supported files in every nested directory.
    Returns:
        - A list of discovered source file Path objects.
        - A set of paths identified as Git repositories (containing a .git directory).
        - A set of paths identified as Flutter project roots (containing pubspec.yaml).
    """
    discovered_files: list[Path] = []
    git_repos: set[Path] = set()
    flutter_roots: set[Path] = set()

    # If the path is a single file, handle it immediately
    if root_path.is_file():
        if discover_language(root_path) in SUPPORTED_EXTENSIONS.values():
            discovered_files.append(root_path)
        return discovered_files, git_repos, flutter_roots

    # Resolve target directory
    resolved_root = root_path.resolve()

    for root, dirs, files in os.walk(resolved_root):
        current_dir = Path(root)

        # Check if this directory is a Git repository
        if ".git" in dirs:
            git_repos.add(current_dir)

        # Check if this directory is a Flutter project root
        if "pubspec.yaml" in files:
            flutter_roots.add(current_dir)

        # In-place modify dirs to skip ignored directories and hidden folders
        dirs[:] = visible_directories(current_dir, dirs, files)

        for file in files:
            file_path = current_dir / file
            lang = discover_language(file_path)
            if lang in SUPPORTED_EXTENSIONS.values() and not _leaves_root(file_path, resolved_root):
                discovered_files.append(file_path)

    # If the root itself is a git repository (contains .git directly)
    if (resolved_root / ".git").exists():
        git_repos.add(resolved_root)

    # If the root itself is a Flutter project
    if (resolved_root / "pubspec.yaml").exists():
        flutter_roots.add(resolved_root)

    return discovered_files, git_repos, flutter_roots

def get_scan_targets(root_path: Path) -> tuple[list[Path], dict[str, int], int]:
    """
    Discovers all supported files under root_path, aggregates language counts,
    and calculates the number of distinct repositories found.
    """
    path = Path(root_path).resolve()
    if not path.exists():
        raise FileNotFoundError(f"Path does not exist: {root_path}")

    # Step 1: Discover files, git repos, and Flutter roots
    discovered_files, git_repos, flutter_roots = discover_files(path)

    # Step 2: Aggregate language stats
    lang_stats: dict[str, int] = dict.fromkeys(SUPPORTED_EXTENSIONS.values(), 0)
    for f in discovered_files:
        lang = discover_language(f)
        if lang:
            lang_stats[lang] = lang_stats.get(lang, 0) + 1

    # Step 3: Determine repository count
    # If the target is a file, it's 1 repository
    if path.is_file():
        repo_count = 1 if discovered_files else 0
        return discovered_files, lang_stats, repo_count

    # Merge all project roots (git + flutter) — each is a distinct repo
    all_project_roots = git_repos | flutter_roots
    if not all_project_roots and is_project_root(path):
        all_project_roots = {path}

    if all_project_roots:
        # Remove roots that are children of other roots (nested monorepos)
        # to avoid double-counting. Keep the most specific (deepest) root per file.
        repo_count = len(all_project_roots)
    else:
        # Heuristic: Count immediate subdirectories that contain discovered files,
        # excluding Flutter structural dirs, plus root if it has direct files.
        active_subdirs: set[Path] = set()
        has_root_files = False

        for f in discovered_files:
            try:
                relative = f.relative_to(path)
                parts = relative.parts
                if len(parts) > 1:
                    first_dir = parts[0]
                    # Skip Flutter structural dirs — they belong to the parent
                    if first_dir not in FLUTTER_STRUCTURAL_DIRS and first_dir not in _TEST_DIRS:
                        active_subdirs.add(path / first_dir)
                    else:
                        has_root_files = True  # treat as belonging to root
                else:
                    has_root_files = True
            except ValueError:
                has_root_files = True

        repo_count = len(active_subdirs)
        if has_root_files:
            repo_count += 1

        # Ensure that if we have files but 0 calculated repositories, fall back to 1
        if repo_count == 0 and discovered_files:
            repo_count = 1

    return discovered_files, lang_stats, repo_count

def group_files_by_repository(
    root_path: Path,
    discovered_files: list[Path],
    git_repos: set[Path],
    flutter_roots: set[Path] | None = None,
) -> dict[Path, list[Path]]:
    """
    Groups discovered files under their respective repository root directories.

    Priority order:
      1. Git repositories (closest ancestor .git)
      2. Flutter project roots (closest ancestor pubspec.yaml)
      3. Heuristic: immediate subdirectories of root_path, skipping
         Flutter structural dirs (ios/android/lib/test/…).
    """
    if root_path.is_file():
        return {root_path.parent: [root_path]}

    repos: dict[Path, list[Path]] = {}

    # Merge git repos and flutter roots into a single set of project roots
    all_roots: set[Path] = set(git_repos)
    if flutter_roots:
        all_roots |= flutter_roots
    if not all_roots and is_project_root(root_path):
        all_roots = {root_path}

    if all_roots:
        # Sort deepest first so the most specific ancestor wins
        sorted_roots = sorted(all_roots, key=lambda p: len(p.parts), reverse=True)
        for f in discovered_files:
            matched = False
            for repo in sorted_roots:
                if repo == f or repo in f.parents:
                    repos.setdefault(repo, []).append(f)
                    matched = True
                    break
            if not matched:
                repos.setdefault(root_path, []).append(f)
    else:
        # Heuristic: immediate subdirectories, but collapse Flutter structural
        # dirs back to their parent (treating the parent as the project root).
        for f in discovered_files:
            try:
                relative = f.relative_to(root_path)
                parts = relative.parts
                if len(parts) > 1:
                    first_dir = parts[0]
                    # A Flutter structural directory belongs to the project above it,
                    # and so do tests.
                    repo_path = root_path if first_dir in FLUTTER_STRUCTURAL_DIRS or first_dir in _TEST_DIRS else root_path / first_dir
                else:
                    repo_path = root_path
                repos.setdefault(repo_path, []).append(f)
            except ValueError:
                repos.setdefault(root_path, []).append(f)

    return repos


