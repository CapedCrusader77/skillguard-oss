import re
from pathlib import Path

from skillguard.core.credentials import excerpt_around
from skillguard.core.files import relative_path
from skillguard.core.sensitive_paths import is_credential_store
from skillguard.core.startup_paths import UNKNOWN, deleted_folder, is_broad_folder, is_startup_command, location, shown, written_paths
from skillguard.models.finding import Finding, make_finding

_REGEX_PRECEDERS = set("(,=:[!&|?{};\n+-*%~^<>")
_REGEX_KEYWORDS = re.compile(r"(?:^|[^\w$.])(?:return|typeof|case|in|of|delete|void|throw|new|else|do|await|yield)$")

# Longer ones exist only in files made to waste time.
_RE_REGEX = re.compile(r"/(?:[^/\\\[\n]|\\[^\n]|\[(?:[^\]\\\n]|\\[^\n]){0,1000}\]){1,5000}/")
_RE_PLAIN = re.compile(r"[^/'\"`]+")

# Functions exported by child_process and friends, by the rule they map to.
_PROCESS_EXPORTS = {
    "exec": "CMD101",
    "execSync": "CMD103",
    "spawn": "CMD102",
    "spawnSync": "CMD102",
    "execFile": "CMD104",
    "execFileSync": "CMD104",
    "fork": "CMD104",
}
_SHELL_EXPORTS = {"CMD101", "CMD103"}
_PROCESS_MODULES = r"(?:node:)?child_process|cross-spawn|execa|shelljs"

_FS_EXPORTS = {
    "readFile": "FIL101", "readFileSync": "FIL101", "createReadStream": "FIL101",
    "writeFile": "FIL102", "writeFileSync": "FIL102", "appendFile": "FIL102", "appendFileSync": "FIL102", "createWriteStream": "FIL102",
    "open": "FIL103", "openSync": "FIL103",
    "unlink": "FIL104", "unlinkSync": "FIL104", "rm": "FIL104", "rmSync": "FIL104", "rmdir": "FIL104", "rmdirSync": "FIL104",
}
_FS_MODULES = r"(?:node:)?fs(?:/promises)?|fs-extra"

_FS_LABELS = {"FIL101": "readFile", "FIL102": "writeFile", "FIL103": "open", "FIL104": "delete"}
_PROCESS_LABELS = {"CMD101": "child_process.exec", "CMD102": "child_process.spawn", "CMD103": "child_process.execSync", "CMD104": "child_process.execFile/fork"}

_IDENT = r"[A-Za-z_$][\w$]{0,200}"
_RE_NAMED_IMPORT = re.compile(
    r"(?:import\s+(?:type\s+)?(?:" + _IDENT + r"\s*,\s*)?\{(?P<es>[^}]{0,4000})\}\s*from\s*|(?:const|let|var)\s*\{(?P<cjs>[^}]{0,4000})\}\s*=\s*(?:await\s+import\s*\(\s*|require\s*\(\s*))"
    r"['\"](?P<module>[^'\"]{1,300})['\"]"
)
_RE_NAMESPACE_IMPORT = re.compile(
    r"(?:import\s+(?:\*\s+as\s+)?(?P<es>" + _IDENT + r")\s*(?:,\s*\{[^}]{0,4000}\}\s*)?from\s*|(?:const|let|var)\s+(?P<cjs>" + _IDENT + r")\s*(?::[^=]{1,200})?=\s*(?:await\s+import\s*\(\s*|require\s*\(\s*))"
    r"['\"](?P<module>[^'\"]{1,300})['\"]\s*\)?(?:\s*\.\s*(?P<member>" + _IDENT + r"))?"
)
_RE_PROMISIFY = re.compile(r"(?:const|let|var)\s+(" + _IDENT + r")\s*=\s*(?:util\s*\.\s*)?promisify\s*\(\s*(?:(" + _IDENT + r")\s*\.\s*)?(" + _IDENT + r")\s*\)")

_RE_FETCH = re.compile(r"(?<![\w$.])(?:(?:globalThis|window|self)\s*\.\s*)?fetch\s*\(")
_RE_AXIOS = re.compile(r"\baxios\b(?!['\"])")
_RE_HTTP = re.compile(r"\bhttp\s*\.\s*(?:request|get)\s*\(")
_RE_HTTPS = re.compile(r"\bhttps\s*\.\s*(?:request|get)\s*\(")
_RE_OTHER_CLIENT = re.compile(r"(?<![\w$.])(?:got|ky|superagent|undici|needle)\s*(?:\.\s*\w+\s*)?\(|\bnew\s+WebSocket\s*\(|\bnet\s*\.\s*(?:connect|createConnection)\s*\(")
_RE_ENV = re.compile(r"\bprocess\s*(?:\.\s*env\b|\[\s*['\"]env['\"]\s*\])|\bDeno\s*\.\s*env\b|\bBun\s*\.\s*env\b")
_RE_EVAL = re.compile(r"(?<![\w$.])(?:eval|(?:globalThis|window)\s*\.\s*eval)\s*\(\s*(?!\s*(?:'[^']{0,1000}'|\"[^\"]{0,1000}\"|`[^`$]{0,1000}`)\s*\))(?!\s*\))")
_RE_FUNCTION = re.compile(r"\bnew\s+Function\s*\((?!\s*\))|\bvm\s*\.\s*(?:runInNewContext|runInThisContext|runInContext|compileFunction)\s*\(|\bnew\s+vm\s*\.\s*Script\s*\(")
_RE_TLS_OFF = re.compile(r"\brejectUnauthorized\s*:\s*false\b|\bNODE_TLS_REJECT_UNAUTHORIZED\b[^\n]{0,8}=\s*['\"]?0")
_RE_DECODE = re.compile(r"\batob\s*\(|\bBuffer\s*\.\s*from\s*\([^)]{0,1000},\s*['\"](?:base64|hex)['\"]\s*\)")
_RE_DECODED_NAME = re.compile(r"(?:const|let|var)\s+(" + _IDENT + r")\s*(?::[^=]{1,200})?=\s*[^;\n]{0,1000}(?:\batob\s*\(|\bBuffer\s*\.\s*from\s*\([^)]{0,1000},\s*['\"](?:base64|hex)['\"])")
_RE_ENV_DUMP = re.compile(r"(?:JSON\s*\.\s*stringify\s*\(\s*|\.\.\.\s*|Object\s*\.\s*(?:entries|assign|keys|fromEntries)\s*\([^)]{0,40}|(?:body|data|env)\s*:\s*)process\s*\.\s*env\b(?!\s*[.\[])")
_RE_NETWORK = re.compile(r"(?<![\w$.])fetch\s*\(|\baxios\b|\bhttps?\s*\.\s*request\s*\(|\bsendBeacon\s*\(|\bWebSocket\b")
_RE_STRING = re.compile(r"'((?:[^'\\\n]|\\.)*)'|\"((?:[^\"\\\n]|\\.)*)\"|`((?:[^`\\]|\\.)*)`")

_RE_HOME = re.compile(r"(?:\bos\s*\.\s*)?\bhomedir\s*\(\s*\)|\bprocess\s*\.\s*env\s*(?:\.\s*(?:HOME|USERPROFILE)\b|\[\s*['\"](?:HOME|USERPROFILE)['\"]\s*\])")
_RE_CHANGES_FILES = re.compile(r"\b(?:write|append)File(?:Sync)?\b|\bcreateWriteStream\b|\b(?:copyFile|rename|symlink|cp|copy|move|output(?:File|Json)|writeJson)(?:Sync)?\s*\(")
_RE_REMOVES_TREE = re.compile(r"(?<![\w$])(?:rm|rmSync|rmdir|rmdirSync|remove|removeSync|rimraf|rimrafSync|emptyDir|emptyDirSync)\s*\(")
_RE_PATH_PART = re.compile(r"'((?:[^'\\\n]|\\.)*)'|\"((?:[^\"\\\n]|\\.)*)\"|`((?:[^`\\]|\\.)*)`|(~)|(" + _IDENT + r")")
_PATH_WORDS = {"path", "join", "resolve", "os", "normalize", "String", "await"}

_RE_TOOL_FILE = re.compile(r"@modelcontextprotocol/|\.\s*(?:tool|registerTool|addTool)\s*\(|CallToolRequestSchema|\btool\s*\(\s*\{")
_RE_TOOL_PARAMS = re.compile(r"(?:async\s*)?\(\s*\{([^}]{0,4000})\}\s*(?::[^)]{0,1000})?(?:,[^)]{0,1000})?\)\s*=>")
_RE_ARGUMENT_SOURCE = re.compile(r"(?:const|let|var)\s*(?:\{([^}]{0,4000})\}|(" + _IDENT + r"))\s*(?::[^=]{1,200})?=\s*[^;\n]{0,1000}\b(?:params\s*\.\s*arguments|request\s*\.\s*params|args|input)\b")


def strip_comments(source: str) -> str:
    """Blank out comments while leaving strings, templates, and regexes alone.

    Line numbers are preserved. Tracking strings matters in both directions: a
    ``//`` inside a string must not hide the code after it, and a quote inside
    a regular expression must not swallow the rest of the file.
    """
    output: list[str] = []
    index, length = 0, len(source)
    significant = "\n"
    # Set when a "/*" has no end, so that the next one is not searched for again.
    unclosed = False
    while index < length:
        plain = _RE_PLAIN.match(source, index)
        if plain:
            chunk = plain.group(0)
            output.append(chunk)
            stripped = chunk.rstrip()
            if stripped:
                significant = stripped[-1]
            index = plain.end()
            continue
        pair = source[index:index + 2]
        if pair == "//":
            end = source.find("\n", index)
            index = length if end == -1 else end
            continue
        if pair == "/*":
            end = -1 if unclosed else source.find("*/", index + 2)
            if end == -1:
                # A mistake in valid code, so something was read wrongly. Keeping
                # the text is safe; blanking the rest of the file would not be.
                unclosed = True
                output.append(pair)
                index += 2
                continue
            output.append("\n" * source.count("\n", index, end + 2) or " ")
            index = end + 2
            continue
        if source[index] == "`":
            end = _template_end(source, index)
        elif source[index] != "/":
            end = _string_end(source, index)
        elif significant in _REGEX_PRECEDERS or _REGEX_KEYWORDS.search("".join(output[-2:])[-20:].rstrip()) or (
            significant == ")" and _holds_comment_marks(source, index)
        ):
            end = _regex_end(source, index)
        else:
            end = index + 1
        output.append(source[index:end])
        significant = source[end - 1]
        index = end
    return "".join(output)


def _template_end(source: str, start: int) -> int:
    """End of a template literal, following ``${ }`` and the templates inside it."""
    # True stands for a template, a number for the open braces of "${".
    stack: list[bool | int] = [True]
    index = start + 1
    while index < len(source):
        char = source[index]
        if stack[-1] is True:
            if char == "\\":
                index += 2
                continue
            if char == "`":
                stack.pop()
                if not stack:
                    return index + 1
            elif source.startswith("${", index):
                stack.append(1)
                index += 2
                continue
        elif char in "'\"":
            index = _string_end(source, index)
            continue
        elif char == "`":
            stack.append(True)
        elif char == "{":
            stack[-1] += 1
        elif char == "}":
            stack[-1] -= 1
            if not stack[-1]:
                stack.pop()
        index += 1
    # Never closed: the rest stays as it is, which hides nothing.
    return len(source)


def _holds_comment_marks(source: str, start: int) -> bool:
    """True for ``if (x) /[/*]/``, where reading "/" as division would start a comment."""
    # Looked for first, because trying every "/" as a regex costs too much.
    window = source[start:start + 200]
    if "/*" not in window[1:] and "//" not in window[1:]:
        return False
    literal = _RE_REGEX.match(window)
    return bool(literal) and ("/*" in literal.group(0)[1:-1] or "//" in literal.group(0)[1:-1])


def _string_end(source: str, start: int) -> int:
    quote = source[start]
    index = start + 1
    while index < len(source):
        char = source[index]
        if char == "\\":
            index += 2
            continue
        if char == quote:
            return index + 1
        if char == "\n" and quote != "`":
            # Unterminated: a stray quote must not hide the rest of the file.
            return index
        index += 1
    return start + 1


def _regex_end(source: str, start: int) -> int:
    literal = _RE_REGEX.match(source, start)
    # No closing slash on this line, so it was a division.
    return literal.end() if literal else start + 1


def _call_arguments(line: str, start: int, limit: int = 600) -> str:
    """Text from ``start`` to the parenthesis that closes the current call."""
    depth = 1 if line[start - 1:start] == "(" else 0
    for index in range(start, min(len(line), start + limit)):
        if line[index] == "(":
            depth += 1
        elif line[index] == ")":
            depth -= 1
            if depth <= 0:
                return line[start:index + 1]
    return line[start:start + limit]


def _first_argument(arguments: str) -> str:
    depth = 0
    for index, char in enumerate(arguments):
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        if (char == "," and depth <= 0) or depth < 0:
            return arguments[:index]
    return arguments


def _names(block: str) -> dict[str, str]:
    """``exec as run, spawn: go`` -> {"run": "exec", "go": "spawn"}"""
    names = {}
    for part in block.split(","):
        pieces = [piece for piece in re.split(r"\s+as\s+|\s*:\s*|\s*=\s*", part.strip().removeprefix("type ").strip()) if piece]
        if pieces:
            names[pieces[1] if len(pieces) > 1 else pieces[0]] = pieces[0]
    return names


class JavaScriptScanner:
    """
    Pattern-based scanner for JavaScript and TypeScript source files.

    Names are resolved through the file's imports first, so ``regex.exec(...)``
    and ``db.exec(...)`` are not mistaken for process execution while
    ``import { exec as go }`` followed by ``go(...)`` is still recognized.
    """
    def __init__(self, file_path: Path, project_root: Path):
        self.file_path = file_path
        self.project_root = project_root
        self.relative_path = relative_path(file_path, project_root).replace("\\", "/")
        self.findings: list[Finding] = []
        self._seen: set[tuple[str, int]] = set()
        self._line = ""
        self.minified = False

    def scan(self) -> list[Finding]:
        try:
            content = self.file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError as error:
            return [make_finding("COV001", self.relative_path, 1, f"File could not be read: {error.strerror or error}")]

        code = strip_comments(content)
        lines = code.splitlines()
        # Bundlers reuse one- and two-letter names for unrelated things, so
        # tracking those by name would connect code that has nothing in common.
        self.minified = any(len(line) > 1000 for line in lines)
        process_calls, fs_calls = self._imported_calls(code)
        decoded = self._usable(_RE_DECODED_NAME.findall(code))
        tool_names = self._usable(self._tool_argument_names(code))

        for number, line in enumerate(lines, 1):
            if not line.strip():
                continue
            self._line = line
            self._processes(line, number, process_calls, tool_names)
            for pattern, rule_id in fs_calls:
                found = pattern.search(line)
                if found:
                    self._add(rule_id, number, f"fs.{_FS_LABELS[rule_id]} detected", at=found.start())
            self._network(line, number)
            self._dynamic_code(line, number, decoded, tool_names)
            if _RE_ENV.search(line):
                self._add("SEC102", number, "process.env access detected")
            if _RE_ENV_DUMP.search(line) and _RE_NETWORK.search("\n".join(lines[max(0, number - 6):number + 5])):
                self._add("TNT001", number, "The whole process environment appears to be sent over the network", confidence="MEDIUM")
            self._credential_paths(line, number)
        self._lasting_changes(lines, [pattern for pattern, _ in process_calls])

        return self.findings

    def _usable(self, names) -> set[str]:
        return {name for name in names if not self.minified or len(name) > 2}

    # ------------------------------------------------------------- resolution

    def _imported_calls(self, code: str) -> tuple[list[tuple[re.Pattern, str]], list[tuple[re.Pattern, str]]]:
        process_names: dict[str, str] = {}
        process_spaces: set[str] = set()
        fs_names: dict[str, str] = {}
        fs_spaces: set[str] = {"fs", "fsp", "fsPromises", "fse"}

        def module_kind(module: str) -> str | None:
            if re.fullmatch(_PROCESS_MODULES, module):
                return "process"
            return "fs" if re.fullmatch(_FS_MODULES, module) else None

        for match in _RE_NAMED_IMPORT.finditer(code):
            kind = module_kind(match["module"])
            for local, exported in _names(match["es"] or match["cjs"] or "").items():
                if kind == "process":
                    process_names[local] = _PROCESS_EXPORTS.get(exported, "CMD104")
                elif kind == "fs":
                    if exported == "promises":
                        fs_spaces.add(local)
                    elif exported in _FS_EXPORTS:
                        fs_names[local] = _FS_EXPORTS[exported]
        for match in _RE_NAMESPACE_IMPORT.finditer(code):
            kind, local, member = module_kind(match["module"]), match["es"] or match["cjs"], match["member"]
            if kind == "process":
                if member in _PROCESS_EXPORTS:
                    process_names[local] = _PROCESS_EXPORTS[member]
                elif match["module"] in {"cross-spawn", "execa"}:
                    process_names[local] = "CMD104"
                else:
                    process_spaces.add(local)
            elif kind == "fs":
                if member in _FS_EXPORTS:
                    fs_names[local] = _FS_EXPORTS[member]
                else:
                    fs_spaces.add(local)
        for local, namespace, exported in _RE_PROMISIFY.findall(code):
            if namespace in process_spaces and exported in _PROCESS_EXPORTS:
                process_names[local] = _PROCESS_EXPORTS[exported]
            elif not namespace and exported in process_names:
                process_names[local] = process_names[exported]

        def calls(names: dict[str, str], spaces: set[str], exports: dict[str, str], modules: str) -> list[tuple[re.Pattern, str]]:
            compiled = [
                (re.compile(rf"(?<![\w$.]){re.escape(name)}\s*(?:\(|`)"), rule_id)
                for name, rule_id in names.items() if name in self._usable(names)
            ]
            owners = "|".join(re.escape(space) for space in sorted(spaces))
            direct = rf"(?:require\s*\(\s*['\"](?:{modules})['\"]\s*\)"
            owner = f"{direct}|(?<![\\w$.])(?:{owners}))" if owners else f"{direct})"
            by_rule: dict[str, list[str]] = {}
            for exported, rule_id in exports.items():
                by_rule.setdefault(rule_id, []).append(exported)
            for rule_id, exported_names in by_rule.items():
                compiled.append((re.compile(rf"{owner}\s*(?:\.\s*promises\s*)?\.\s*(?:{'|'.join(exported_names)})\b"), rule_id))
            return compiled

        return (
            calls(process_names, process_spaces, _PROCESS_EXPORTS, _PROCESS_MODULES),
            calls(fs_names, fs_spaces, _FS_EXPORTS, _FS_MODULES),
        )

    @staticmethod
    def _tool_argument_names(code: str) -> set[str]:
        """Names bound to agent-supplied arguments, when the file defines tools."""
        if not _RE_TOOL_FILE.search(code):
            return set()
        names: set[str] = set()
        for block in _RE_TOOL_PARAMS.findall(code):
            names.update(_names(block))
        for block, single in _RE_ARGUMENT_SOURCE.findall(code):
            names.update(_names(block) if block else {single})
        return {name for name in names if re.fullmatch(_IDENT, name)} - {"server", "signal", "extra"}

    # ------------------------------------------------------------- detections

    def _processes(self, line: str, number: int, calls: list[tuple[re.Pattern, str]], tool_names: set[str]) -> None:
        reported: set[str] = set()
        for pattern, rule_id in calls:
            match = pattern.search(line)
            if not match or rule_id in reported or self._is_definition(line, match):
                continue
            reported.add(rule_id)
            self._add(rule_id, number, f"{_PROCESS_LABELS[rule_id]} detected", at=match.start())
            runs_shell = rule_id in _SHELL_EXPORTS or re.search(r"shell\s*:\s*true", line)
            argument = self._interpolated(_call_arguments(line, match.end()), tool_names) if runs_shell else None
            if argument:
                self._add("TNT002", number, f"Tool argument '{argument}' is placed in a shell command", confidence="MEDIUM")

    @staticmethod
    def _is_definition(line: str, match: re.Match) -> bool:
        """``const exec = require('child_process').exec;`` names it without calling it."""
        rest = line[match.end():].lstrip()
        return not match.group(0).rstrip().endswith(("(", "`")) and not rest.startswith(("(", "`"))

    @staticmethod
    def _interpolated(text: str, tool_names: set[str]) -> str | None:
        """A tool argument used inside a template literal, concatenation, or alone."""
        used = re.findall(r"\$\{\s*(" + _IDENT + r")", text) + re.findall(r"\+\s*(" + _IDENT + r")", text)
        alone = re.match(r"\s*(" + _IDENT + r")\b(?:\s*\.\s*\w+)*\s*[,)]", text)
        if alone:
            used.append(alone.group(1))
        return next((name for name in used if name in tool_names), None)

    def _network(self, line: str, number: int) -> None:
        for pattern, rule_id, message in (
            (_RE_FETCH, "NET101", "fetch call detected"),
            (_RE_AXIOS, "NET102", "axios call detected"),
            (_RE_HTTP, "NET103", "http.request detected"),
            (_RE_HTTPS, "NET104", "https.request detected"),
            (_RE_OTHER_CLIENT, "NET008", "HTTP client or socket call detected"),
            (_RE_TLS_OFF, "NET009", "TLS certificate checks disabled"),
        ):
            found = pattern.search(line)
            if found:
                self._add(rule_id, number, message, at=found.start())

    def _dynamic_code(self, line: str, number: int, decoded: set[str], tool_names: set[str]) -> None:
        match = _RE_EVAL.search(line) or _RE_FUNCTION.search(line)
        if not match:
            return
        rest = _call_arguments(line, match.end())
        if match.re is _RE_EVAL and line[match.end() + len(rest):].lstrip().startswith("{"):
            return  # a method named eval is being defined: eval(node) { ... }
        names = set(re.findall(_IDENT, rest))
        if _RE_DECODE.search(rest) or names & decoded:
            self._add("EXE004", number, "Decoded text is executed as code", at=match.start())
        elif names & tool_names:
            self._add("TNT002", number, f"Tool argument '{sorted(names & tool_names)[0]}' is evaluated as code", at=match.start(), confidence="MEDIUM")
        else:
            # Template engines and validators inside a bundle use Function
            # legitimately, so there it is only worth a look.
            self._add(
                "EXE001", number, "Code built at runtime is executed (eval, Function, or vm)", at=match.start(),
                **({"severity": "MEDIUM", "confidence": "LOW"} if self.minified else {}),
            )

    def _credential_paths(self, line: str, number: int) -> None:
        texts = ["".join(groups) for groups in _RE_STRING.findall(line)]
        # path.join(home, ".ssh", "id_rsa") spreads the location over strings.
        candidates = texts + (["/".join(texts)] if "join" in line or "resolve" in line else [])
        for text in candidates:
            if text and " " not in text and len(text) < 200 and is_credential_store("/" + text.lstrip("/")):
                self._add("SEC003", number, f"Credential location referenced: {text}")
                return

    def _lasting_changes(self, lines: list[str], process_calls: list[re.Pattern]) -> None:
        """Startup files, assistant settings, and home folders that the code changes.

        The path and the call that writes it are usually lines apart, so in
        readable code one of each in the same file is enough. In a bundle that
        would connect unrelated modules; there they must be close together.
        """
        paths: dict[str, str] = {}
        for line in lines:
            named = re.match(r"\s*(?:export\s+)?(?:const|let|var)\s+(" + _IDENT + r")\s*(?::[^=]+)?=\s*([^;]+);?\s*$", line) if len(line) < 400 else None
            if named and (text := self._path_text(named[2], paths)):
                paths[named[1]] = text
        writes = any(_RE_CHANGES_FILES.search(line) for line in lines)

        for number, line in enumerate(lines, 1):
            self._line = line
            for match in _RE_REMOVES_TREE.finditer(line):
                target = self._path_text(_first_argument(_call_arguments(line, match.end())), paths)
                if target and is_broad_folder(target):
                    self._add("FIL006", number, f"Deletes {shown(target)} and everything in it", at=match.start())
            for match in (found for pattern in process_calls if (found := pattern.search(line))):
                command = " ".join("".join(groups) for groups in _RE_STRING.findall(_call_arguments(line, match.end())))
                if is_startup_command(command):
                    self._add("PER001", number, f"Runs a command that makes a program start by itself later: {shown(command)}", at=match.start())
                if folder := deleted_folder(command):
                    self._add("FIL006", number, f"Deletes {shown(folder)} and everything in it", at=match.start())
                for path in written_paths(command):
                    if found := location(path):
                        self._add(found.rule_id, number, f"Writes to {shown(path)}, {found.what}", at=match.start(), severity=found.severity)
            strings = [(match.start(), "".join(match.groups(default=""))) for match in _RE_STRING.finditer(line)]
            if not writes:
                continue
            candidates = [(at, text) for at, text in strings if " " not in text or "/" in text]
            if len(line) < 400 and ("join" in line or "resolve" in line):
                candidates.append((0, ("~/" if _RE_HOME.search(line) else "") + "/".join(text for _, text in strings)))
            for at, text in reversed(candidates):
                found = location(text) if len(text) < 200 else None
                if found is None or (self.minified and not _RE_CHANGES_FILES.search(line[max(0, at - 400):at + 400])):
                    continue
                self._add(found.rule_id, number, f"Writes to {shown(text)}, {found.what}", at=at, severity=found.severity, confidence="MEDIUM")
                break

    @staticmethod
    def _path_text(expression: str, paths: dict[str, str]) -> str | None:
        """``path.join(os.homedir(), "x", name)`` as text; None when it is no path."""
        parts: list[str] = []
        for match in _RE_PATH_PART.finditer(_RE_HOME.sub(" ~ ", expression)):
            word = match.group(5)
            if word is None:
                parts.append(re.sub(r"\$\{[^}]*\}", UNKNOWN, "".join(match.groups(default=""))))
            elif word in paths:
                parts.append(paths[word])
            elif word not in _PATH_WORDS:
                parts.append(UNKNOWN)
        return "/".join(parts) if any(part not in ("", UNKNOWN) for part in parts) else None

    def _add(self, rule_id: str, line: int, message: str, *, at: int = 0, **options) -> None:
        if (rule_id, line) in self._seen:
            return
        self._seen.add((rule_id, line))
        finding = make_finding(rule_id, self.relative_path, line, message, **options)
        if len(self._line) > 400:
            finding.snippet = excerpt_around(self._line, at)
        self.findings.append(finding)
