import ast
import warnings
from pathlib import Path

from skillguard.core.files import relative_path
from skillguard.models.finding import Finding, make_finding

_STAR_IMPORTS = {
    "subprocess": {"Popen", "run", "call", "check_output", "check_call", "getoutput", "getstatusoutput"},
    "os": {"system", "popen", "walk", "getenv", "environ", "remove", "unlink"},
    "glob": {"glob"},
    "pathlib": {"Path"},
    "requests": {"get", "post", "put", "delete", "patch", "request", "Session"},
    "shutil": {"rmtree"},
    "pickle": {"load", "loads"},
}


class BaseDetector(ast.NodeVisitor):
    """
    Base AST Visitor that tracks module imports, aliases, and resolves names/attributes
    to their fully qualified module paths.
    """
    def __init__(self, file_path: Path, project_root: Path):
        self.file_path = file_path
        self.project_root = project_root
        self.relative_path = relative_path(file_path, project_root).replace("\\", "/")
        self.findings: list[Finding] = []
        self.imports = {}
        self.aliases: dict[str, str] = {}

    def report(self, rule_id: str, node: ast.AST, message: str, **options) -> None:
        self.findings.append(make_finding(rule_id, self.relative_path, getattr(node, "lineno", 1), message, **options))

    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            local_name = alias.asname or alias.name
            self.imports[local_name] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom):
        if node.module:
            for alias in node.names:
                if alias.name == "*":
                    self.imports[f"star:{node.module}"] = True
                else:
                    local_name = alias.asname or alias.name
                    self.imports[local_name] = f"{node.module}.{alias.name}"
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign):
        self.track_alias(node)
        self.generic_visit(node)

    def track_alias(self, node: ast.Assign) -> None:
        """Follow ``run = subprocess.run`` so renaming does not hide a call."""
        if len(node.targets) != 1 or not isinstance(node.targets[0], ast.Name):
            return
        target = node.targets[0].id
        if isinstance(node.value, (ast.Name, ast.Attribute)) or _is_indirection(node.value):
            resolved = self.resolve_attribute(node.value)
            if resolved and "(" not in resolved and (
                "." in resolved or resolved in self.imports.values() or resolved in {"eval", "exec", "open", "__import__"}
            ):
                self.aliases[target] = resolved
                return
        # The name now holds something else. Imports are kept on purpose:
        # "requests = None" in an ImportError fallback must not hide the module.
        self.aliases.pop(target, None)

    def resolve_name(self, name: str) -> str:
        if name in self.aliases:
            return self.aliases[name]
        if name in self.imports:
            return self.imports[name]

        # Check star imports
        for module, names in _STAR_IMPORTS.items():
            if f"star:{module}" in self.imports and name in names:
                return f"{module}.{name}"
        return name

    def resolve_attribute(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return self.resolve_name(node.id)
        if isinstance(node, ast.Attribute):
            value_str = self.resolve_attribute(node.value)
            # An unresolved receiver is marked, so ``thing().open()`` is not
            # mistaken for the builtin ``open()``.
            return f"{value_str or '?'}.{node.attr}"
        if isinstance(node, ast.Call):
            func = self.resolve_attribute(node.func)
            # getattr(os, "system") and __import__("os") are the same objects
            # as the plain spelling, and are a common way to dodge scanners.
            if func in {"getattr", "builtins.getattr"} and len(node.args) >= 2 and _constant_text(node.args[1]):
                return f"{self.resolve_attribute(node.args[0]) or '?'}.{_constant_text(node.args[1])}"
            if func in {"__import__", "builtins.__import__", "importlib.import_module"} and node.args and _constant_text(node.args[0]):
                return _constant_text(node.args[0])
            return f"{func}()" if func else ""
        return ""


def _constant_text(node: ast.AST) -> str:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else ""


def _is_indirection(node: ast.AST) -> bool:
    return isinstance(node, ast.Call) and isinstance(node.func, (ast.Name, ast.Attribute)) and (
        getattr(node.func, "id", None) in {"getattr", "__import__"} or getattr(node.func, "attr", None) in {"import_module", "getattr", "__import__"}
    )


def parse_source(source: str, filename: str = "<unknown>") -> ast.Module:
    """Parse untrusted source without echoing its SyntaxWarnings."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return ast.parse(source, filename=filename)


def scan_file(file_path: Path, project_root: Path) -> list[Finding]:
    """
    Parse a python file into an AST and run all detectors on it.

    A file that cannot be parsed yields a COV001 finding. Returning nothing
    would make unreadable code look the same as harmless code.
    """
    # Import detectors locally to avoid circular dependencies
    from skillguard.scanners.code_detector import CodeExecutionDetector
    from skillguard.scanners.command_detector import CommandDetector
    from skillguard.scanners.file_detector import FileDetector
    from skillguard.scanners.network_detector import NetworkDetector
    from skillguard.scanners.persistence_detector import PersistenceDetector
    from skillguard.scanners.python_dataflow import DataFlowAnalyzer
    from skillguard.scanners.secret_detector import SecretDetector

    shown_path = relative_path(file_path, project_root).replace("\\", "/")
    try:
        source = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError as e:
        return [make_finding("COV001", shown_path, 1, f"File could not be read: {e.strerror or e}")]
    try:
        tree = parse_source(source, str(file_path))
    except SyntaxError as e:
        return [make_finding("COV001", shown_path, e.lineno or 1, f"Python file could not be parsed: {e.msg}")]
    except (ValueError, RecursionError, MemoryError) as e:
        return [make_finding("COV001", shown_path, 1, f"Python file could not be parsed: {type(e).__name__}")]

    findings: list[Finding] = []
    for detector_type in (CommandDetector, CodeExecutionDetector, FileDetector, NetworkDetector, SecretDetector, PersistenceDetector):
        detector = detector_type(file_path, project_root)
        try:
            detector.visit(tree)
        except RecursionError:
            findings.append(make_finding("COV001", shown_path, 1, "Python file is nested too deeply to analyze fully"))
        findings.extend(detector.findings)
    try:
        findings.extend(DataFlowAnalyzer(tree, shown_path).run())
    except RecursionError:
        findings.append(make_finding("COV001", shown_path, 1, "Python file is nested too deeply to analyze fully"))

    return findings
