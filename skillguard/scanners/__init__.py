from pathlib import Path

from skillguard.models.finding import Finding
from skillguard.scanners.code_detector import CodeExecutionDetector
from skillguard.scanners.command_detector import CommandDetector
from skillguard.scanners.dart_scanner import DartScanner
from skillguard.scanners.file_detector import FileDetector
from skillguard.scanners.javascript_scanner import JavaScriptScanner
from skillguard.scanners.network_detector import NetworkDetector
from skillguard.scanners.pattern_scanner import LANGUAGES, PatternScanner
from skillguard.scanners.python_scanner import BaseDetector, scan_file
from skillguard.scanners.secret_detector import SecretDetector
from skillguard.scanners.shell_scanner import ShellScanner
from skillguard.scanners.typescript_scanner import TypeScriptScanner

_SCANNERS = {
    "Python": scan_file,
    "JavaScript": lambda path, root: JavaScriptScanner(path, root).scan(),
    "TypeScript": lambda path, root: TypeScriptScanner(path, root).scan(),
    "Shell": lambda path, root: ShellScanner(path, root).scan(),
}


def scan_source_file(file_path: Path, project_root: Path) -> list[Finding]:
    """Scan one source file with the scanner for its language."""
    from skillguard.core.files import MAX_FILE_BYTES, relative_path
    from skillguard.core.repository_discovery import discover_language
    from skillguard.models.finding import make_finding

    language = discover_language(file_path) or ""
    scanner = _SCANNERS.get(language)
    if scanner is None:
        if language not in LANGUAGES:
            return []

        def scanner(path: Path, root: Path) -> list[Finding]:
            return PatternScanner(path, root, language).scan()
    try:
        size = file_path.stat().st_size
    except OSError:
        size = 0
    if size > MAX_FILE_BYTES:
        megabytes = size / 1024 / 1024
        return [make_finding("COV001", relative_path(file_path, project_root), 1, f"File is too large to analyze ({megabytes:.1f} MB)")]
    return scanner(file_path, project_root)


__all__ = [
    "BaseDetector",
    "CodeExecutionDetector",
    "CommandDetector",
    "DartScanner",
    "FileDetector",
    "JavaScriptScanner",
    "NetworkDetector",
    "PatternScanner",
    "SecretDetector",
    "ShellScanner",
    "TypeScriptScanner",
    "scan_file",
    "scan_source_file",
]
