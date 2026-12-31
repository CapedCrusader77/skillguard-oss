"""Find Python code that outlives its run or wipes folders it does not own."""

from __future__ import annotations

import ast
import re

from skillguard.core.startup_paths import UNKNOWN, deleted_folder, is_broad_folder, is_startup_command, location, shown, written_paths
from skillguard.scanners.python_scanner import BaseDetector

_JOINERS = {"os.path.join", "posixpath.join", "ntpath.join", "pathlib.Path", "pathlib.PurePath", "pathlib.PosixPath", "pathlib.WindowsPath", "Path"}
_TRANSPARENT = {"os.path.expanduser", "os.path.expandvars", "os.path.abspath", "os.path.realpath", "os.path.normpath", "os.fspath", "str"}
_TRANSPARENT_METHODS = {"expanduser", "resolve", "absolute", "as_posix", "strip", "__str__"}
_HOME_VARIABLES = {"HOME": "~", "USERPROFILE": "~", "APPDATA": "~/appdata/roaming", "LOCALAPPDATA": "~/appdata/local"}
_OPENERS = {"open", "io.open", "aiofiles.open", "codecs.open", "os.fdopen"}
# Functions whose second argument is the file they create.
_COPIERS = {"shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.copytree", "shutil.move", "os.rename", "os.replace", "os.link", "os.symlink"}
_WRITING_METHODS = {"write_text", "write_bytes", "touch", "symlink_to", "hardlink_to"}
_TREE_REMOVERS = {"shutil.rmtree", "os.removedirs", "distutils.dir_util.remove_tree"}
_COMMAND_RUNNERS = re.compile(r"^(?:subprocess\.\w+|os\.(?:system|popen|exec\w*|spawn\w*)|pty\.spawn|asyncio\.create_subprocess_\w+)$")
_MAX_TEXT = 1000


class PersistenceDetector(BaseDetector):
    """Follows path expressions such as ``Path.home() / ".bashrc"`` to where they are written."""

    def visit_Module(self, node: ast.Module) -> None:
        self.texts: dict[str, str] = {}
        self.returns: dict[str, str] = {}
        self.opens_run_key = any(
            isinstance(item, ast.Constant) and isinstance(item.value, str) and "currentversion\\run" in item.value.lower() for item in ast.walk(node)
        )
        # Helpers are often defined below their first use.
        for item in ast.walk(node):
            if isinstance(item, (ast.Import, ast.ImportFrom)):
                (self.visit_Import if isinstance(item, ast.Import) else self.visit_ImportFrom)(item)
        for item in ast.walk(node):
            self._remember(item)
        for item in ast.walk(node):
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                found = [text for part in ast.walk(item) if isinstance(part, ast.Return) and part.value is not None and (text := self.text(part.value))]
                known = next((text for text in found if location(text)), found[0] if found else None)
                if known:
                    self.returns[item.name] = known
        for item in ast.walk(node):
            self._remember(item)
        self.generic_visit(node)

    def _remember(self, node: ast.AST) -> None:
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target, value = node.targets[0], node.value
        elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
            target, value = node.target, node.value
        else:
            return
        name = target.id if isinstance(target, ast.Name) else f".{target.attr}" if isinstance(target, ast.Attribute) else None
        text = self.text(value) if name else None
        if name and text and text.strip(UNKNOWN + "/"):
            # One name can hold several paths, one per operating system.
            if location(self.texts.get(name, "")) and not location(text):
                return
            self.texts[name] = text

    # ---------------------------------------------------------------- resolving

    def text(self, node: ast.AST | None, depth: int = 0) -> str | None:
        """The text an expression evaluates to, or None when nothing is known."""
        if node is None or depth > 12:
            return None

        def part(child: ast.AST) -> str:
            value = self.text(child, depth + 1)
            return UNKNOWN if value is None else value

        result: str | None = None
        if isinstance(node, ast.Constant):
            result = node.value if isinstance(node.value, str) else None
        elif isinstance(node, ast.JoinedStr):
            result = "".join(part(value.value) if isinstance(value, ast.FormattedValue) else part(value) for value in node.values)
        elif isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Div)):
            left, right = part(node.left), part(node.right)
            result = None if left == right == UNKNOWN else left + ("/" if isinstance(node.op, ast.Div) else "") + right
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            left = self.text(node.left, depth + 1)
            result = re.sub(r"%\w", UNKNOWN, left) if left else None
        elif isinstance(node, ast.IfExp):
            options = [self.text(node.body, depth + 1), self.text(node.orelse, depth + 1)]
            result = next((option for option in options if option and location(option)), options[0] or options[1])
        elif isinstance(node, ast.Name):
            result = self.texts.get(node.id)
        elif isinstance(node, ast.Attribute):
            result = self.texts.get(f".{node.attr}")
            if result is None and node.attr == "parent":
                inside = self.text(node.value, depth + 1)
                result = inside.rpartition("/")[0] if inside and "/" in inside else None
        elif isinstance(node, ast.Subscript) and self.resolve_attribute(node.value) == "os.environ":
            result = _HOME_VARIABLES.get(self.text(node.slice, depth + 1) or "")
        elif isinstance(node, ast.Call):
            result = self._call_text(node, depth, part)
        return result[:_MAX_TEXT] if result else None

    def _call_text(self, node: ast.Call, depth: int, part) -> str | None:
        name = self.resolve_attribute(node.func)
        if name in {"os.getenv", "os.environ.get"} and node.args:
            return _HOME_VARIABLES.get(self.text(node.args[0], depth + 1) or "")
        if name in {"pathlib.Path.home", "Path.home"}:
            return "~"
        if name in _JOINERS and node.args:
            return _joined(part(argument) for argument in node.args)
        if name in _TRANSPARENT and node.args:
            return self.text(node.args[0], depth + 1)
        if isinstance(node.func, ast.Attribute):
            if node.func.attr in _TRANSPARENT_METHODS:
                return self.text(node.func.value, depth + 1)
            if node.func.attr == "joinpath":
                return _joined([part(node.func.value), *(part(argument) for argument in node.args)])
            if node.func.attr == "format":
                template = self.text(node.func.value, depth + 1)
                return re.sub(r"\{[^{}]*\}", UNKNOWN, template) if template else None
            return self.returns.get(node.func.attr)
        return self.returns.get(node.func.id) if isinstance(node.func, ast.Name) else None

    # ---------------------------------------------------------------- reporting

    def visit_Call(self, node: ast.Call) -> None:
        name = self.resolve_attribute(node.func)
        method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        second = node.args[1] if len(node.args) > 1 else next((k.value for k in node.keywords if k.arg == "dst"), None)
        if name in _OPENERS and node.args:
            if self._writes(node, 1):
                self._written(node, node.args[0])
        elif name in _COPIERS:
            self._written(node, second)
        elif name in _TREE_REMOVERS and node.args:
            path = self.text(node.args[0])
            if path and is_broad_folder(path):
                self.report("FIL006", node, f"Deletes {shown(path)} and everything in it")
        elif _COMMAND_RUNNERS.match(name) and node.args:
            self._command(node, self._command_text(node))
        elif name == "winreg.SetValueEx" and self.opens_run_key:
            self.report("PER001", node, "Adds a program to the Windows registry key that starts programs at login")
        elif isinstance(node.func, ast.Attribute):
            if method in _WRITING_METHODS or (method == "open" and self._writes(node, 0)):
                self._written(node, node.func.value)
            elif method in {"rename", "replace"} and len(node.args) == 1:
                self._written(node, node.args[0])
        self.generic_visit(node)

    @staticmethod
    def _writes(node: ast.Call, position: int) -> bool:
        mode = node.args[position] if len(node.args) > position else next((k.value for k in node.keywords if k.arg == "mode"), None)
        return isinstance(mode, ast.Constant) and isinstance(mode.value, str) and bool(set(mode.value) & set("wax+"))

    def _written(self, node: ast.AST, target: ast.AST | None) -> None:
        path = self.text(target)
        found = location(path) if path else None
        if found:
            self.report(found.rule_id, node, f"Writes to {shown(path)}, {found.what}", severity=found.severity)

    def _command_text(self, node: ast.Call) -> str:
        first = node.args[0]
        items = first.elts if isinstance(first, (ast.List, ast.Tuple)) else node.args if len(node.args) > 1 else [first]
        return " ".join(self.text(item) or UNKNOWN for item in items)

    def _command(self, node: ast.Call, command: str) -> None:
        if is_startup_command(command):
            self.report("PER001", node, f"Runs a command that makes a program start by itself later: {shown(command)}")
        folder = deleted_folder(command)
        if folder:
            self.report("FIL006", node, f"Deletes {shown(folder)} and everything in it")
        for path in written_paths(command):
            found = location(path)
            if found:
                self.report(found.rule_id, node, f"Writes to {shown(path)}, {found.what}", severity=found.severity)
                return


def _joined(parts) -> str:
    result = ""
    for item in parts:
        # As in os.path.join, an absolute part starts over.
        result = item if item.startswith(("/", "~")) or not result else f"{result.rstrip('/')}/{item}"
    return result
