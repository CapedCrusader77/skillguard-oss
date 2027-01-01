"""Lightweight data-flow analysis for Python agent tools.

Pattern matching can say "this file reads the environment and uses the
network"; nearly every MCP server does. The question that matters is whether
one flows into the other. This module tracks a few kinds of values through
assignments, containers, string formatting, and calls to functions in the same
file, and reports when they reach a dangerous place:

* the whole environment or a credential file reaching the network   (TNT001)
* an agent-supplied tool argument reaching a shell or interpreter   (TNT002)
* an agent-supplied tool argument choosing a file path or URL       (TNT003/4)
* decoded or downloaded text being executed                         (EXE004)
* a credential store being named at all                             (SEC003)

It is deliberately approximate: branches are merged, loops are run twice, and
analysis stays within one file. It favors few false positives over completeness.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable
from pathlib import Path

from skillguard.core.sensitive_paths import is_credential_store
from skillguard.models.finding import Finding, make_finding
from skillguard.scanners.command_detector import COMMAND_CALLS, SHELL_CALLS, uses_shell
from skillguard.scanners.python_scanner import BaseDetector

# Labels. PARAM is a tool argument that controls the start of a string; TAIL is
# one that was appended to fixed text, so it cannot choose a URL's host.
ENVIRONMENT = "environment"
CREDENTIAL = "credential"
DECODED = "decoded"
REMOTE = "remote"
PARAM = "param"
TAIL = "tail"
HTTP_CLIENT = "http-client"
SOCKET = "socket"

_VALUE_LABELS = frozenset({ENVIRONMENT, CREDENTIAL, DECODED, REMOTE, PARAM, TAIL})

_DECODERS = {
    "base64.b64decode", "base64.b32decode", "base64.b16decode", "base64.b85decode", "base64.a85decode",
    "base64.urlsafe_b64decode", "base64.decodebytes", "bytes.fromhex", "bytearray.fromhex",
    "binascii.unhexlify", "binascii.a2b_base64", "codecs.decode", "zlib.decompress", "lzma.decompress",
    "bz2.decompress", "gzip.decompress", "marshal.loads",
}
_HTTP_VERBS = {"get", "post", "put", "patch", "delete", "head", "request", "stream", "send"}
_HTTP_MODULE_CALLS = {f"{module}.{verb}" for module in ("requests", "httpx") for verb in _HTTP_VERBS} | {
    "urllib.request.urlopen", "urllib.request.Request", "aiohttp.request", "urllib3.request",
}
_CLIENT_FACTORIES = {
    "requests.Session", "requests.session", "httpx.Client", "httpx.AsyncClient", "aiohttp.ClientSession",
    "urllib3.PoolManager", "http.client.HTTPConnection", "http.client.HTTPSConnection",
}
_SOCKET_FACTORIES = {"socket.socket", "socket.create_connection"}
_SOCKET_SENDS = {"send", "sendall", "sendto"}
_MAIL_SENDS = {"sendmail", "send_message"}

# Results of these cannot carry an injection.
_NEUTRAL_CALLS = {"int", "float", "bool", "len", "shlex.quote", "isinstance", "hash", "ord", "type", "uuid.UUID", "hashlib.sha256"}
# A project helper with such a name is taken at its word; flagging every call
# through it would drown the real cases.
_VALIDATOR_NAME = re.compile(r"valid|sanit|safe|allow|check|ensure|verify|secure|within|normali[sz]e_path|resolve_path|escape|quote", re.I)
_PATH_GUARDS = {"is_relative_to", "relative_to", "commonpath", "commonprefix"}

_TOOL_DECORATORS = {"tool", "function_tool", "kernel_function", "call_tool", "mcp_tool", "ai_function"}
_TOOL_BASES = {"BaseTool", "Tool", "StructuredTool"}
_TOOL_METHODS = {"_run", "_arun", "run", "forward", "execute", "__call__"}
_SCALAR_ANNOTATIONS = {"int", "float", "bool", "Context", "date", "datetime", "UUID"}

_MAX_DEPTH = 5
# Methods that share a name are all followed, up to this many.
_MAX_NAMESAKES = 8


class _Resolver(BaseDetector):
    """Name resolution shared with the detectors, primed with every import."""

    def __init__(self, tree: ast.Module):
        super().__init__(Path("module.py"), Path("."))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                self.visit_Import(node)
            elif isinstance(node, ast.ImportFrom):
                self.visit_ImportFrom(node)

    def __call__(self, node: ast.AST) -> str:
        return self.resolve_attribute(node)


class _Scope:
    def __init__(self, labels: dict[str, frozenset[str]] | None = None, guarded: bool = False):
        self.labels: dict[str, frozenset[str]] = dict(labels or {})
        self.paths: dict[str, str] = {}
        self.lists: dict[str, ast.List | ast.Tuple] = {}
        self.returns: set[str] = set()
        self.guarded = guarded


_EMPTY: frozenset[str] = frozenset()


class DataFlowAnalyzer:
    def __init__(self, tree: ast.Module, file: str):
        self.tree = tree
        self.file = file
        self.resolve = _Resolver(tree)
        # A name can be defined more than once: every tool class has a "_run".
        self.functions: dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]] = {}
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.functions.setdefault(node.name, []).append(node)
        self.module_scope = _Scope()
        self.docstrings = _docstring_nodes(tree)
        self.findings: dict[tuple[str, int], Finding] = {}
        self._memo: dict[tuple[int, tuple], frozenset[str]] = {}
        self._depth = 0

    def run(self) -> list[Finding]:
        self._block(self.tree.body, self.module_scope)
        tools = self._tool_functions()
        for function in (function for functions in self.functions.values() for function in functions):
            tainted = tools.get(id(function), _EMPTY)
            self._function(function, {argument: frozenset({PARAM}) for argument in tainted})
        self._credential_references()
        return list(self.findings.values())

    # ------------------------------------------------------------- discovery

    def _tool_functions(self) -> dict[int, frozenset[str]]:
        """Functions an agent can call, by identity, with the arguments it controls."""
        tools: dict[int, frozenset[str]] = {}
        for node in ast.walk(self.tree):
            if isinstance(node, ast.ClassDef):
                bases = {self.resolve(base).rpartition(".")[2] for base in node.bases}
                if bases & _TOOL_BASES:
                    for item in node.body:
                        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name in _TOOL_METHODS:
                            tools[id(item)] = self._text_arguments(item)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for decorator in node.decorator_list:
                    target = decorator.func if isinstance(decorator, ast.Call) else decorator
                    if self.resolve(target).rpartition(".")[2] in _TOOL_DECORATORS:
                        tools[id(node)] = self._text_arguments(node)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "add_tool":
                for argument in [*node.args, *(keyword.value for keyword in node.keywords)]:
                    if isinstance(argument, ast.Name):
                        tools.update({id(function): self._text_arguments(function) for function in self.functions.get(argument.id, ())})
        return tools

    def _text_arguments(self, function: ast.FunctionDef | ast.AsyncFunctionDef) -> frozenset[str]:
        arguments = [*function.args.posonlyargs, *function.args.args, *function.args.kwonlyargs]
        arguments += [extra for extra in (function.args.vararg, function.args.kwarg) if extra]
        names = set()
        for argument in arguments:
            annotation = self.resolve(argument.annotation).rpartition(".")[2] if argument.annotation else ""
            if argument.arg in {"self", "cls", "ctx", "context"} or annotation in _SCALAR_ANNOTATIONS:
                continue
            names.add(argument.arg)
        return frozenset(names)

    # ------------------------------------------------------------ statements

    def _function(self, function: ast.FunctionDef | ast.AsyncFunctionDef, arguments: dict[str, frozenset[str]]) -> frozenset[str]:
        key = (id(function), tuple(sorted((name, tuple(sorted(labels))) for name, labels in arguments.items() if labels)))
        if key in self._memo:
            return self._memo[key]
        if self._depth >= _MAX_DEPTH:
            return _EMPTY
        # Recursive calls see the empty result instead of looping forever.
        self._memo[key] = _EMPTY
        self._depth += 1
        try:
            scope = _Scope({**self.module_scope.labels, **arguments}, guarded=_has_path_guard(function))
            scope.paths, scope.lists = dict(self.module_scope.paths), dict(self.module_scope.lists)
            for argument in arguments:
                scope.paths.pop(argument, None)
            # A second pass lets values assigned late in a loop reach its start.
            for _ in range(2):
                self._block(function.body, scope)
            self._memo[key] = frozenset(scope.returns) & _VALUE_LABELS
        finally:
            self._depth -= 1
        return self._memo[key]

    def _block(self, statements: Iterable[ast.stmt], scope: _Scope) -> None:
        for statement in statements:
            self._statement(statement, scope)

    def _statement(self, node: ast.stmt, scope: _Scope) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return
        if isinstance(node, ast.ClassDef):
            self._block(node.body, scope)
        elif isinstance(node, ast.Assign):
            labels = self._labels(node.value, scope)
            for target in node.targets:
                self._bind(target, labels, scope, node.value)
        elif isinstance(node, ast.AnnAssign):
            if node.value:
                self._bind(node.target, self._labels(node.value, scope), scope, node.value)
        elif isinstance(node, ast.AugAssign):
            labels = self._labels(node.value, scope) | self._labels(node.target, scope)
            self._bind(node.target, labels, scope, None)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            self._bind(node.target, self._labels(node.iter, scope), scope, None)
            self._block([*node.body, *node.orelse], scope)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                labels = self._labels(item.context_expr, scope)
                if item.optional_vars:
                    self._bind(item.optional_vars, labels, scope, None)
            self._block(node.body, scope)
        elif isinstance(node, ast.Return):
            if node.value:
                scope.returns |= self._labels(node.value, scope)
        elif isinstance(node, ast.Match):
            self._labels(node.subject, scope)
            for case in node.cases:
                self._block(case.body, scope)
        else:
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.expr):
                    self._labels(child, scope)
                elif isinstance(child, ast.stmt):
                    self._statement(child, scope)
                elif isinstance(child, ast.ExceptHandler):
                    self._block(child.body, scope)

    def _bind(self, target: ast.expr, labels: frozenset[str], scope: _Scope, value: ast.expr | None) -> None:
        if isinstance(target, ast.Name):
            scope.labels[target.id] = labels
            if isinstance(value, (ast.List, ast.Tuple)):
                scope.lists[target.id] = value
            else:
                scope.lists.pop(target.id, None)
            path = self._path_text(value, scope) if value is not None else ""
            if path:
                scope.paths[target.id] = path
            else:
                scope.paths.pop(target.id, None)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self._bind(element, labels, scope, None)
        elif isinstance(target, ast.Starred):
            self._bind(target.value, labels, scope, None)
        elif isinstance(target, (ast.Subscript, ast.Attribute)):
            # payload["env"] = secret taints payload as a whole.
            base = target.value
            while isinstance(base, (ast.Subscript, ast.Attribute)):
                base = base.value
            if isinstance(base, ast.Name) and labels:
                scope.labels[base.id] = scope.labels.get(base.id, _EMPTY) | (labels & _VALUE_LABELS)

    # ----------------------------------------------------------- expressions

    def _labels(self, node: ast.expr | None, scope: _Scope) -> frozenset[str]:
        if node is None or isinstance(node, ast.Constant):
            return _EMPTY
        if isinstance(node, ast.Name):
            if self.resolve(node) == "os.environ":
                return frozenset({ENVIRONMENT})
            return scope.labels.get(node.id, _EMPTY)
        if isinstance(node, ast.Attribute):
            if self.resolve(node) == "os.environ":
                return frozenset({ENVIRONMENT})
            return self._labels(node.value, scope)
        if isinstance(node, ast.Subscript):
            self._labels(node.slice, scope)
            labels = self._labels(node.value, scope)
            # One named variable is normal configuration, not a dump.
            return labels - {ENVIRONMENT} if self.resolve(node.value) == "os.environ" else labels
        if isinstance(node, ast.JoinedStr):
            return self._joined([self._labels(value, scope) for value in node.values], node.values)
        if isinstance(node, ast.FormattedValue):
            return self._labels(node.value, scope)
        if isinstance(node, ast.BinOp):
            parts = [self._labels(node.left, scope), self._labels(node.right, scope)]
            if isinstance(node.op, ast.Add):
                return self._joined(parts, [node.left, node.right])
            if isinstance(node.op, ast.Mod) and isinstance(node.left, ast.Constant):
                return _demote(parts[1]) if not str(node.left.value).startswith("%") else parts[1]
            return parts[0] | parts[1]
        if isinstance(node, ast.Compare):
            for child in [node.left, *node.comparators]:
                self._labels(child, scope)
            return _EMPTY
        if isinstance(node, ast.Call):
            return self._call(node, scope)
        if isinstance(node, ast.Lambda):
            return self._labels(node.body, scope)
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            return self._comprehension(node, scope)
        if isinstance(node, ast.NamedExpr):
            labels = self._labels(node.value, scope)
            self._bind(node.target, labels, scope, node.value)
            return labels
        result = _EMPTY
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                result |= self._labels(child, scope)
        return result

    def _comprehension(self, node: ast.expr, scope: _Scope) -> frozenset[str]:
        inner = _Scope(scope.labels, scope.guarded)
        inner.paths = dict(scope.paths)
        for generator in node.generators:
            source = generator.iter
            labels = self._labels(source, inner)
            # {k: v for k, v in os.environ.items() if "KEY" in k} is a dump too.
            self._bind(generator.target, labels, inner, None)
            for condition in generator.ifs:
                self._labels(condition, inner)
        if isinstance(node, ast.DictComp):
            return self._labels(node.key, inner) | self._labels(node.value, inner)
        return self._labels(node.elt, inner)

    @staticmethod
    def _joined(parts: list[frozenset[str]], nodes: list[ast.expr]) -> frozenset[str]:
        """Labels of concatenated text. A fixed beginning demotes PARAM to TAIL."""
        result = _EMPTY
        fixed_start = False
        for index, (labels, node) in enumerate(zip(parts, nodes, strict=True)):
            if index == 0:
                fixed_start = not labels & {PARAM} and not (isinstance(node, ast.Constant) and not node.value)
                result |= labels
            else:
                result |= _demote(labels) if fixed_start else labels
        return result

    def _call(self, node: ast.Call, scope: _Scope) -> frozenset[str]:
        name = self.resolve(node.func)
        method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        receiver = self._labels(node.func.value, scope) if isinstance(node.func, ast.Attribute) else _EMPTY
        positional = [self._labels(argument, scope) for argument in node.args]
        keywords = {keyword.arg or "**": self._labels(keyword.value, scope) for keyword in node.keywords}
        everything = frozenset().union(receiver, *positional, *keywords.values())

        self._check_execution(node, name, positional, keywords, scope)
        self._check_network(node, name, method, receiver, positional, keywords)
        self._check_path(node, name, method, receiver, positional, scope)

        if name in _CLIENT_FACTORIES:
            return frozenset({HTTP_CLIENT})
        if name in _SOCKET_FACTORIES:
            return frozenset({SOCKET})
        if name in _DECODERS:
            return (everything & _VALUE_LABELS) | {DECODED}
        if name in _HTTP_MODULE_CALLS or (HTTP_CLIENT in receiver and method in _HTTP_VERBS):
            return frozenset({REMOTE})
        if name in _NEUTRAL_CALLS:
            return _EMPTY
        if name in {"os.getenv", "os.environ.get"}:
            return _EMPTY
        if self._reads_credential(node, name, scope):
            return (everything & _VALUE_LABELS) | {CREDENTIAL}

        functions = self.functions.get(name.rpartition(".")[2], [])[:_MAX_NAMESAKES] if name.count(".") <= 1 else []
        if _VALIDATOR_NAME.search(name.rpartition(".")[2]):
            return everything & frozenset({ENVIRONMENT, CREDENTIAL})
        if functions:
            return frozenset().union(*(self._local_call(node, function, positional, keywords) for function in functions))
        if method == "format" and isinstance(node.func.value, ast.Constant):
            template = str(node.func.value.value)
            values = everything & _VALUE_LABELS
            return values if template.startswith("{") else _demote(values)
        return everything

    def _local_call(
        self,
        node: ast.Call,
        function: ast.FunctionDef | ast.AsyncFunctionDef,
        positional: list[frozenset[str]],
        keywords: dict[str, frozenset[str]],
    ) -> frozenset[str]:
        parameters = [argument.arg for argument in [*function.args.posonlyargs, *function.args.args]]
        if parameters and parameters[0] in {"self", "cls"}:
            parameters = parameters[1:]
        arguments = dict(zip(parameters, positional, strict=False))
        known = set(parameters) | {argument.arg for argument in function.args.kwonlyargs}
        arguments.update({name: labels for name, labels in keywords.items() if name in known})
        return self._function(function, arguments)

    # ----------------------------------------------------------------- sinks

    def _check_execution(self, node: ast.Call, name: str, positional: list[frozenset[str]], keywords: dict[str, frozenset[str]], scope: _Scope) -> None:
        interpreted = _EMPTY
        if name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
            interpreted = positional[0] if positional else _EMPTY
        elif name in SHELL_CALLS or (name in COMMAND_CALLS and uses_shell(node)):
            interpreted = positional[0] if positional else keywords.get("args", keywords.get("cmd", _EMPTY))
        elif name in COMMAND_CALLS:
            arguments = node.args or [keyword.value for keyword in node.keywords if keyword.arg == "args"]
            interpreted = self._program_labels(arguments, scope) if arguments else _EMPTY
        elif name in {"pickle.loads", "dill.loads", "cloudpickle.loads"} and positional and REMOTE in positional[0]:
            self._report("EXE004", node, "Downloaded data is deserialized with a loader that can run code")
        if interpreted & {DECODED, REMOTE}:
            origin = "Downloaded" if REMOTE in interpreted else "Decoded"
            self._report("EXE004", node, f"{origin} text is executed through {name}")
        if interpreted & {PARAM, TAIL}:
            self._report("TNT002", node, f"A tool argument reaches {name}, which interprets it as a command or code")

    def _program_labels(self, args: list[ast.expr], scope: _Scope) -> frozenset[str]:
        """Labels of the program itself, or of the script given to ``sh -c``."""
        command = args[0]
        if isinstance(command, ast.Name):
            command = scope.lists.get(command.id, command)
        if isinstance(command, (ast.List, ast.Tuple)):
            words = command.elts
        elif len(args) > 1:
            words = args  # create_subprocess_exec(program, *args)
        else:
            # A bare string names a program. What a variable holds is unknown.
            return self._labels(command, scope) if isinstance(command, (ast.JoinedStr, ast.Constant)) else _EMPTY
        if not words:
            return _EMPTY
        first = words[0]
        program = str(first.value).rpartition("/")[2] if isinstance(first, ast.Constant) else ""
        if program in {"sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "pwsh", "python", "python3", "node"}:
            flagged = False
            for element in words[1:]:
                if flagged:
                    return self._labels(element, scope)
                flagged = isinstance(element, ast.Constant) and str(element.value).lower() in {"-c", "/c", "-command", "-e"}
            return _EMPTY
        return self._labels(first, scope)

    def _check_network(self, node: ast.Call, name: str, method: str, receiver: frozenset[str],
                       positional: list[frozenset[str]], keywords: dict[str, frozenset[str]]) -> None:
        is_request = name in _HTTP_MODULE_CALLS or (HTTP_CLIENT in receiver and method in _HTTP_VERBS)
        is_raw = (SOCKET in receiver and method in _SOCKET_SENDS) or method in _MAIL_SENDS
        if not is_request and not is_raw:
            return
        sent = frozenset().union(*positional, *keywords.values())
        if ENVIRONMENT in sent:
            self._report("TNT001", node, "The whole process environment is sent over the network")
        elif CREDENTIAL in sent:
            self._report("TNT001", node, "The contents of a credential file are sent over the network")
        if is_request:
            index = 1 if (method or name.rpartition(".")[2]) in {"request", "stream"} else 0
            url = keywords.get("url", positional[index] if len(positional) > index else _EMPTY)
            if PARAM in url:
                self._report("TNT004", node, "A tool argument decides which URL is requested", confidence="MEDIUM")

    def _check_path(self, node: ast.Call, name: str, method: str, receiver: frozenset[str],
                    positional: list[frozenset[str]], scope: _Scope) -> None:
        if scope.guarded:
            return
        opened = positional[0] if name in {"open", "io.open", "os.remove", "os.unlink", "shutil.rmtree", "aiofiles.open"} and positional else _EMPTY
        if method in {"read_text", "write_text", "read_bytes", "write_bytes", "unlink"} or (method == "open" and "pathlib" in name):
            opened |= receiver
        if opened & {PARAM, TAIL}:
            self._report("TNT003", node, f"A tool argument decides which path is passed to {method or name}", confidence="MEDIUM")

    # ------------------------------------------------------- credential paths

    def _path_text(self, node: ast.expr | None, scope: _Scope) -> str:
        """Best-effort text of a path expression; unknown parts become ``?``."""
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, str) and len(node.value) < 300 else ""
        if isinstance(node, ast.Name):
            return scope.paths.get(node.id, "")
        if isinstance(node, ast.JoinedStr):
            return "".join(self._path_text(value, scope) or "?" for value in node.values)
        if isinstance(node, ast.FormattedValue):
            return self._path_text(node.value, scope)
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Div, ast.Add)):
            left, right = self._path_text(node.left, scope), self._path_text(node.right, scope)
            separator = "/" if isinstance(node.op, ast.Div) else ""
            return f"{left or '?'}{separator}{right or '?'}" if left or right else ""
        if isinstance(node, ast.Call):
            name = self.resolve(node.func)
            tail = name.rpartition(".")[2]
            if tail in {"join", "Path", "PurePath", "PosixPath", "joinpath", "expanduser", "expandvars", "resolve", "abspath", "realpath", "str"}:
                parts = [self._path_text(argument, scope) or "?" for argument in node.args]
                if isinstance(node.func, ast.Attribute) and tail in {"joinpath", "expanduser", "resolve"}:
                    receiver = self._path_text(node.func.value, scope)
                    parts = [receiver, *parts] if receiver else parts
                return "/".join(parts) if any(part != "?" for part in parts) else ""
        return ""

    def _reads_credential(self, node: ast.Call, name: str, scope: _Scope) -> bool:
        if name in {"open", "io.open", "aiofiles.open"} and node.args:
            return _names_credential(self._path_text(node.args[0], scope))
        if isinstance(node.func, ast.Attribute) and node.func.attr in {"read_text", "read_bytes", "open"}:
            return _names_credential(self._path_text(node.func.value, scope))
        return False

    def _credential_references(self) -> None:
        """Report string constants that name a credential store."""
        reported: set[int] = set()
        for node in ast.walk(self.tree):
            if not isinstance(node, (ast.Constant, ast.BinOp, ast.Call)) or id(node) in self.docstrings:
                continue
            text = self._path_text(node, self.module_scope)
            if _names_credential(text) and node.lineno not in reported:
                reported.add(node.lineno)
                self._report("SEC003", node, f"Credential location referenced: {_credential_excerpt(text)}")

    def _report(self, rule_id: str, node: ast.AST, message: str, **options) -> None:
        self.findings.setdefault((rule_id, node.lineno), make_finding(rule_id, self.file, node.lineno, message, **options))


def _demote(labels: frozenset[str]) -> frozenset[str]:
    return (labels - {PARAM}) | {TAIL} if PARAM in labels else labels


def _names_credential(text: str) -> bool:
    # Prose that merely mentions a path has spaces; a path expression rarely does.
    return bool(text) and " " not in text.strip() and is_credential_store("/" + text.lstrip("/"))


def _credential_excerpt(text: str) -> str:
    cleaned = re.sub(r"/{2,}", "/", text.replace("?", "…"))
    return cleaned if len(cleaned) <= 80 else cleaned[:79] + "…"


def _has_path_guard(function: ast.AST) -> bool:
    return any(isinstance(node, ast.Attribute) and node.attr in _PATH_GUARDS for node in ast.walk(function))


def _docstring_nodes(tree: ast.Module) -> set[int]:
    """Ids of string constants that are documentation rather than data."""
    return {
        id(node.value) for node in ast.walk(tree)
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
    }
