"""One scanner for languages that are matched by pattern.

A language is a table: how comments look, and which expressions mean what. The
expressions name a package or a type, so ``exec.Command`` is found and a method
of the same name on something else is not. Where a name alone is ambiguous, the
table also says which import must be present.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from skillguard.core.credentials import excerpt_around
from skillguard.core.files import relative_path
from skillguard.core.sensitive_paths import is_credential_store
from skillguard.core.startup_paths import deleted_folder, is_startup_command, location, shown, written_paths
from skillguard.models.finding import Finding, make_finding

RUNS = "CMD401"
READS = "FIL001"
WRITES = "FIL301"
DELETES = "FIL005"
WALKS = "FIL003"
REQUESTS = "NET008"
CONNECTS = "NET007"
NO_TLS = "NET009"
ENVIRONMENT = "SEC301"
EVALUATES = "EXE001"
DESERIALIZES = "EXE002"
LOADS = "EXE003"


@dataclass(frozen=True)
class Pattern:
    rule_id: str
    expression: re.Pattern[str]
    needs: re.Pattern[str] | None = None


def _table(rows: Iterable[tuple[str, ...]]) -> tuple[Pattern, ...]:
    return tuple(Pattern(row[0], re.compile(row[1]), re.compile(row[2]) if len(row) > 2 else None) for row in rows)


@dataclass(frozen=True)
class Language:
    name: str
    patterns: tuple[Pattern, ...]
    line_comments: tuple[str, ...] = ("//",)
    block_comments: bool = True
    # Quotes that hold text. In Rust and Swift a single quote does not.
    quotes: str = "\"'`"
    # Ordinary text in quotes may run over several lines.
    multiline: bool = False


LANGUAGES = {language.name: language for language in (
    Language("Go", _table((
        (RUNS, r"\b(?:exec\.Command(?:Context)?|os\.StartProcess|syscall\.(?:Exec|ForkExec|StartProcess))\s*\("),
        (READS, r"\b(?:os\.(?:Open|ReadFile)|ioutil\.ReadFile)\s*\("),
        (WRITES, r"\b(?:os\.(?:Create|WriteFile|OpenFile|Rename|Symlink)|ioutil\.WriteFile)\s*\("),
        (DELETES, r"\bos\.Remove(?:All)?\s*\("),
        (WALKS, r"\b(?:filepath\.(?:Walk|WalkDir|Glob)|os\.ReadDir|ioutil\.ReadDir)\s*\("),
        (REQUESTS, r"\bhttp\.(?:Get|Post|PostForm|Head|NewRequest(?:WithContext)?|DefaultClient|Client)\b|\bresty\.New\s*\(|\bgrpc\.(?:Dial|NewClient)\w*\s*\(|\bwebsocket\.Dial"),
        (CONNECTS, r"\bnet\.Dial\w*\s*\("),
        (NO_TLS, r"\bInsecureSkipVerify\s*:\s*true\b|\bInsecureSkipVerify\s*=\s*true\b"),
        (ENVIRONMENT, r"\bos\.(?:Getenv|LookupEnv|Environ)\s*\("),
        (LOADS, r"\bplugin\.Open\s*\("),
    ))),
    Language("Rust", _table((
        (RUNS, r"\bCommand::new\s*\(|\bduct::cmd|\bcmd!\s*\(", r"\b(?:std|tokio|async_std)::process\b|\bprocess::Command\b|\bduct\b|\bxshell\b"),
        (READS, r"\bfs::read(?:_to_string)?\s*\(|\bFile::open\s*\("),
        (WRITES, r"\bfs::(?:write|rename|copy)\s*\(|\bFile::create\s*\(|\bOpenOptions::new\s*\("),
        (DELETES, r"\bfs::remove_(?:file|dir|dir_all)\s*\("),
        (WALKS, r"\bWalkDir::new\s*\(|\bfs::read_dir\s*\("),
        (REQUESTS, r"\breqwest::|\bureq::|\bhyper::Client|\bsurf::|\btungstenite::connect"),
        (CONNECTS, r"\b(?:TcpStream|UnixStream)::connect\s*\(|\bUdpSocket::bind\s*\("),
        (NO_TLS, r"\bdanger_accept_invalid_(?:certs|hostnames)\s*\(\s*true"),
        (ENVIRONMENT, r"\benv::vars?(?:_os)?\s*\(|\benvy::from_env"),
        (LOADS, r"\blibloading::|\bLibrary::new\s*\("),
    )), quotes="\"", multiline=True),
    Language("Java", _table((
        (RUNS, r"\bgetRuntime\s*\(\s*\)\s*\.\s*exec\s*\(|\bProcessBuilder\s*\("),
        (READS, r"\bFiles\.(?:read\w*|lines|newBufferedReader|newInputStream)\s*\(|\bnew\s+(?:FileInputStream|FileReader)\s*\("),
        (WRITES, r"\bFiles\.(?:write\w*|copy|move|newBufferedWriter|newOutputStream|create\w+)\s*\(|\bnew\s+(?:FileOutputStream|FileWriter)\s*\("),
        (DELETES, r"\bFiles\.delete\w*\s*\(|\bFileUtils\.(?:delete\w*|forceDelete\w*|cleanDirectory)\s*\("),
        (WALKS, r"\bFiles\.(?:walk\w*|list|find)\s*\("),
        (REQUESTS, r"\bHttpClient\b|\bHttpURLConnection\b|\bopenConnection\s*\(|\bOkHttpClient\b|\bRestTemplate\b|\bWebClient\b|\bRestClient\b"),
        (CONNECTS, r"\bnew\s+(?:Socket|DatagramSocket)\s*\("),
        (NO_TLS, r"\bNoopHostnameVerifier\b|\bALLOW_ALL_HOSTNAME_VERIFIER\b|\bInsecureTrustManagerFactory\b"),
        (ENVIRONMENT, r"\bSystem\.getenv\s*\("),
        (EVALUATES, r"\bScriptEngineManager\b|\bGroovyShell\b"),
        (DESERIALIZES, r"\bnew\s+ObjectInputStream\s*\("),
        (LOADS, r"\bClass\.forName\s*\(|\bnew\s+URLClassLoader\s*\("),
    ))),
    Language("C#", _table((
        (RUNS, r"\bProcess\.Start\s*\(|\bnew\s+ProcessStartInfo\b"),
        (READS, r"\bFile\.(?:Read\w*|Open\w*)\s*\(|\bnew\s+StreamReader\s*\("),
        (WRITES, r"\bFile\.(?:Write\w*|Append\w*|Create\w*|Copy|Move)\s*\(|\bnew\s+StreamWriter\s*\("),
        (DELETES, r"\b(?:File|Directory)\.Delete\s*\("),
        (WALKS, r"\bDirectory\.(?:Get|Enumerate)\w+\s*\("),
        (REQUESTS, r"\bHttpClient\b|\bWebClient\b|\bHttpWebRequest\b|\bRestClient\b"),
        (CONNECTS, r"\bnew\s+(?:TcpClient|UdpClient|Socket)\s*\("),
        (NO_TLS, r"\bDangerousAcceptAnyServerCertificateValidator\b|\bServerCertificate\w*Callback\b[^\n]{0,80}\btrue\b"),
        (ENVIRONMENT, r"\bEnvironment\.GetEnvironmentVariables?\s*\("),
        (EVALUATES, r"\bCSharpScript\.(?:Evaluate|Run)\w*"),
        (DESERIALIZES, r"\bBinaryFormatter\b|\bTypeNameHandling\.(?:All|Auto|Objects)\b"),
        (LOADS, r"\bAssembly\.Load\w*\s*\("),
    ))),
    Language("Ruby", _table((
        (RUNS, r"(?<![\w.:])(?:system|exec|spawn)[\s(]+[\"'\w]|(?:^\s*|[=({\[,]\s*|\b(?:return|puts|if|unless|then|do)\s+)`[^`\n]{1,500}`|%x[\[({]|\bOpen3\.\w+|\bIO\.popen\b"),
        (READS, r"\b(?:File|IO)\.(?:read|open|readlines|foreach|binread)\b"),
        (WRITES, r"\b(?:File|IO)\.(?:write|binwrite|rename)\b|\bFileUtils\.(?:cp|mv|ln)\w*"),
        (DELETES, r"\bFileUtils\.(?:rm|remove)\w*|\bFile\.(?:delete|unlink)\b|\bDir\.(?:rmdir|delete)\b"),
        (WALKS, r"\bDir\.(?:glob|each_child|entries|children)\b|\bDir\[|\bFind\.find\b"),
        (REQUESTS, r"\bNet::HTTP\b|\bHTTParty\b|\bFaraday\b|\bRestClient\b|\bURI\.open\b|\bHTTPX\b"),
        (CONNECTS, r"\b(?:TCPSocket|UDPSocket|UNIXSocket)\b"),
        (NO_TLS, r"\bVERIFY_NONE\b"),
        (ENVIRONMENT, r"\bENV\s*(?:\[|\.fetch|\.to_h|\.each)"),
        (EVALUATES, r"(?<![\w.])eval[\s(]+[^\s)]|\.(?:instance_eval|class_eval)\s*\("),
        (DESERIALIZES, r"\bMarshal\.load\b|\bYAML\.(?:unsafe_load|load)\s*\("),
    )), line_comments=("#",), block_comments=False, multiline=True),
    Language("PHP", _table((
        (RUNS, r"(?<![\w>:$])(?:exec|shell_exec|system|passthru|proc_open|popen|pcntl_exec)\s*\("),
        (READS, r"(?<![\w>:$])(?:file_get_contents|fopen|readfile|file)\s*\("),
        (WRITES, r"(?<![\w>:$])(?:file_put_contents|rename|copy)\s*\("),
        (DELETES, r"(?<![\w>:$])(?:unlink|rmdir)\s*\("),
        (WALKS, r"(?<![\w>:$])(?:scandir|glob)\s*\(|\bRecursiveDirectoryIterator\b"),
        (REQUESTS, r"(?<![\w>:$])curl_(?:init|exec)\s*\(|\bGuzzleHttp\b"),
        (CONNECTS, r"(?<![\w>:$])(?:fsockopen|stream_socket_client|socket_connect)\s*\("),
        (NO_TLS, r"\bCURLOPT_SSL_VERIFY(?:PEER|HOST)\b\s*(?:,|=>)\s*(?:false|0)\b"),
        (ENVIRONMENT, r"(?<![\w>:$])getenv\s*\(|\$_ENV\b"),
        (EVALUATES, r"(?<![\w>:$])(?:eval|create_function)\s*\("),
        (DESERIALIZES, r"(?<![\w>:$])unserialize\s*\("),
    )), line_comments=("//", "#"), multiline=True),
    Language("Swift", _table((
        (RUNS, r"\bProcess\s*\(\s*\)|\bNSTask\b|\bposix_spawn\w*\s*\("),
        (READS, r"\bString\s*\(\s*contentsOf\w*:|\bData\s*\(\s*contentsOf:|\bcontents\s*\(\s*atPath:"),
        (WRITES, r"\.write\s*\(\s*to(?:File)?:|\bcreateFile\s*\(\s*atPath:"),
        (DELETES, r"\bremoveItem\s*\(\s*at"),
        (WALKS, r"\bcontentsOfDirectory\s*\(|\benumerator\s*\(\s*at"),
        (REQUESTS, r"\bURLSession\b|\bAF\.request\b"),
        (CONNECTS, r"\bNWConnection\s*\("),
        (ENVIRONMENT, r"\bprocessInfo\.environment\b|\bgetenv\s*\("),
    )), quotes="\""),
    Language("Dart", _table((
        ("CMD201", r"\bProcess\.run(?:Sync)?\b"),
        ("CMD202", r"\bProcess\.start\b"),
        ("FIL201", r"\bFile\s*\("),
        ("FIL202", r"\bDirectory\s*\("),
        (REQUESTS, r"\bhttp\.get\b"),
        ("NET202", r"\bhttp\.post\b"),
        ("NET203", r"\bDio\b"),
        ("SEC201", r"\bPlatform\.environment\b"),
        (NO_TLS, r"\bbadCertificateCallback\b[^\n]{0,80}\btrue\b"),
    ))),
)}
# Kotlin uses Java's libraries and adds shorter forms.
LANGUAGES["Kotlin"] = Language("Kotlin", LANGUAGES["Java"].patterns + _table((
    (READS, r"\.\s*(?:readText|readLines|readBytes)\s*\("),
    (WRITES, r"\.\s*(?:writeText|writeBytes|appendText)\s*\("),
    (DELETES, r"\.\s*deleteRecursively\s*\("),
    (REQUESTS, r"\bio\.ktor\.client\b"),
)))

_MESSAGES = {
    RUNS: "Starts another program", READS: "Opens a file", WRITES: "Writes a file", DELETES: "Deletes files", WALKS: "Lists directories",
    REQUESTS: "Makes network requests", CONNECTS: "Opens a network connection", NO_TLS: "TLS certificate checks disabled",
    ENVIRONMENT: "Reads environment variables", EVALUATES: "Runs code built at run time", DESERIALIZES: "Turns untrusted data into objects",
    LOADS: "Loads code chosen at run time",
    "CMD201": "Process.run detected (Dart command execution)", "CMD202": "Process.start detected (Dart command execution)",
    "FIL201": "File object detected", "FIL202": "Directory object detected", "NET202": "http.post detected",
    "NET203": "Dio client detected", "SEC201": "Platform.environment access detected",
}
_IS_RUN = frozenset({RUNS, "CMD201", "CMD202"})
_IS_WRITE = frozenset({WRITES, "FIL201"})
_GO_IMPORT = re.compile(r"^[ \t]*(?:import[ \t]+)?(\w+)[ \t]+\"((?:os/exec|os|net/http|net|io/ioutil|path/filepath|plugin|syscall))\"", re.M)
_SHELL_ARGUMENT = re.compile(r"\"(?:/bin/|/usr/bin/)?(?:ba|z|da)?sh\"\s*,\s*\"-l?c\"\s*,(?!\s*\"[^\"\n]*\"\s*[,)])|\"(?:cmd(?:\.exe)?)\"\s*,\s*\"/[cC]\"\s*,(?!\s*\"[^\"\n]*\"\s*[,)])")
_QUOTED = re.compile(r"(?<!\\)\"((?:[^\"\\\n]|\\.){0,2000})\"|(?<!\\)'((?:[^'\\\n]|\\.){0,2000})'|`([^`\n]{0,2000})`")
_DOUBLE_QUOTED = r"(?<!\\)\"(?:[^\"\\\n]|\\.){0,4000}\""
_TEXTS = {True: re.compile(_DOUBLE_QUOTED + r"|(?<!\\)'(?:[^'\\\n]|\\.){0,4000}'"), False: re.compile(_DOUBLE_QUOTED)}
# Raw strings may hold quotes, and '"' is one character.
_RUST_TEXTS = re.compile(r'(?<![\w])b?r(#{1,8})"(?:(?!"\1)[^\n]){0,4000}"\1|' + r"'(?:\\.|[^'\\\n])'|" + _DOUBLE_QUOTED)
_RUST_LITERALS = re.compile(_DOUBLE_QUOTED + r"|'[{}]'")
_HOME = re.compile(r"\b(?:UserHomeDir|home_dir|homeDirectory\w*|homeDirectoryForCurrentUser|SpecialFolder\.UserProfile|Dir\.home|expand_path)\b|\"(?:HOME|USERPROFILE|user\.home)\"")


class PatternScanner:
    """Scan one file of a language in :data:`LANGUAGES`."""

    language = ""

    def __init__(self, file_path: Path, project_root: Path, language: str = ""):
        self.file_path = file_path
        self.relative_path = relative_path(file_path, project_root).replace("\\", "/")
        self.definition = LANGUAGES[language or self.language]
        self.findings: list[Finding] = []
        self._seen: set[tuple[str, int]] = set()

    def scan(self) -> list[Finding]:
        try:
            source = self.file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError as error:
            return [make_finding("COV001", self.relative_path, 1, f"File could not be read: {error.strerror or error}")]
        code = blank_comments(source, self.definition)
        if self.definition.name == "Go":
            code = _expand_go_imports(code)
        if self.definition.name == "Rust":
            code = _without_rust_tests(code)
        active = [pattern for pattern in self.definition.patterns if pattern.needs is None or pattern.needs.search(code)]
        texts = _RUST_TEXTS if self.definition.name == "Rust" else _TEXTS["'" in self.definition.quotes]
        writes = any(pattern.rule_id in _IS_WRITE and pattern.expression.search(code) for pattern in active)

        for number, line in enumerate(code.splitlines(), 1):
            if not line.strip():
                continue
            runs = None
            # Words inside a text are not calls. The quotes stay, and so do lengths.
            bare = texts.sub(lambda match: match.group(0)[0] + " " * (len(match.group(0)) - 2) + match.group(0)[0], line)
            for pattern in active:
                found = pattern.expression.search(bare)
                if found:
                    self._add(pattern.rule_id, number, _MESSAGES[pattern.rule_id], line, found.start())
                    runs = found if pattern.rule_id in _IS_RUN else runs
            if runs:
                self._command(line, number, runs.end())
            self._places(line, number, writes)
        return self.findings

    def _command(self, line: str, number: int, start: int) -> None:
        arguments = line[start:start + 2000]
        if _SHELL_ARGUMENT.search(line[max(0, start - 5):start + 2000]):
            self._add("CMD402", number, "Runs a shell command that is put together at run time", line, start)
        command = " ".join("".join(groups) for groups in _QUOTED.findall(arguments))
        if is_startup_command(command):
            self._add("PER001", number, f"Runs a command that makes a program start by itself later: {shown(command)}", line, start)
        if folder := deleted_folder(command):
            self._add("FIL006", number, f"Deletes {shown(folder)} and everything in it", line, start)
        for path in written_paths(command):
            if found := location(path):
                self._add(found.rule_id, number, f"Writes to {shown(path)}, {found.what}", line, start, severity=found.severity)

    def _places(self, line: str, number: int, writes: bool) -> None:
        """Credential stores, startup files, and assistant settings that the code names."""
        texts = [("".join(match.groups(default="")), match.start()) for match in _QUOTED.finditer(line)]
        # filepath.Join(home, ".ssh", "id_rsa") spreads a path over several texts.
        candidates = [*texts, (("~/" if _HOME.search(line) else "") + "/".join(text for text, _ in texts), 0)]
        for text, at in candidates:
            if not text or len(text) > 200 or (" " in text and "/" not in text):
                continue
            if is_credential_store("/" + text.lstrip("/")):
                self._add("SEC003", number, f"Credential location referenced: {text}", line, at)
            found = location(text) if writes else None
            if found:
                self._add(found.rule_id, number, f"Writes to {shown(text)}, {found.what}", line, at, severity=found.severity, confidence="MEDIUM")

    def _add(self, rule_id: str, number: int, message: str, line: str, at: int, **options) -> None:
        if (rule_id, number) in self._seen:
            return
        self._seen.add((rule_id, number))
        finding = make_finding(rule_id, self.relative_path, number, message, **options)
        if len(line) > 400:
            finding.snippet = excerpt_around(line, at)
        self.findings.append(finding)


_RUST_RAW = re.compile(r"\bb?r(#{0,8})$")


def blank_comments(source: str, language: Language) -> str:
    """Remove comments and keep line numbers. Text in quotes is left alone."""
    starts = [re.escape(mark) for mark in language.line_comments] + ([r"/\*"] if language.block_comments else [])
    if language.name == "Rust":
        # '"' is one character, not the start of a text.
        starts.append(r"'(?:\\.|[^'\\\n])'")
    following = re.compile("|".join([*starts, f"[{language.quotes}]"]))
    output: list[str] = []
    index = 0
    unclosed = False
    while match := following.search(source, index):
        output.append(source[index:match.start()])
        token, index = match.group(0), match.end()
        if token == "/*":
            end = -1 if unclosed else source.find("*/", index)
            if end == -1:
                # Something was read wrongly. Keeping the text hides nothing.
                unclosed, end = True, index
                output.append(token)
            else:
                end += 2
                output.append("\n" * source.count("\n", index, end) or " ")
        elif token in language.line_comments:
            end = source.find("\n", index)
            end = len(source) if end == -1 else end
        elif len(token) > 1:
            end = index
            output.append(token)
        else:
            end = _text_end(source, match.start(), language)
            output.append(source[match.start():end])
        index = end
    output.append(source[index:])
    return "".join(output)


def _text_end(source: str, start: int, language: Language) -> int:
    """Where the text that opens at ``start`` ends."""
    quote, index = source[start], start + 1
    if quote == "`":
        end = source.find("`", index)
        return index if end == -1 else end + 1
    if source.startswith('"""', start):
        end = source.find('"""', start + 3)
        return len(source) if end == -1 else end + 3
    multiline = language.multiline or source[start - 1:start] == "@"  # C# @"..."
    hashes = _RUST_RAW.search(source, max(0, start - 10), start) if language.name == "Rust" else None
    if hashes:
        end = source.find('"' + hashes.group(1), index)
        return len(source) if end == -1 else end + 1 + len(hashes.group(1))
    while index < len(source):
        char = source[index]
        if char == "\\":
            index += 2
            continue
        if char == quote or (char == "\n" and not multiline):
            return index + (char == quote)
        index += 1
    return min(index, len(source))


def _expand_go_imports(code: str) -> str:
    """Write renamed packages under their own name: ``import x "os/exec"``."""
    for alias, package in set(_GO_IMPORT.findall(code)):
        name = package.rpartition("/")[2]
        if alias not in {"_", name, "import"}:
            code = re.sub(rf"\b{re.escape(alias)}\.(?=[A-Z])", f"{name}.", code)
    return code


def _without_rust_tests(code: str) -> str:
    """Blank ``#[cfg(test)] mod tests { ... }``, which no build for users contains."""
    parts, position = [], 0
    bare = _RUST_LITERALS.sub(lambda match: " " * len(match.group(0)), code)
    brace = re.compile(r"[{}]")
    for match in re.finditer(r"#\[cfg\(test\)\]\s{0,50}(?:pub\s+)?mod\s+\w+\s*\{", bare):
        if match.start() < position:
            continue
        depth, end = 1, 0
        for found in brace.finditer(bare, match.end()):
            depth += 1 if found.group(0) == "{" else -1
            if depth == 0:
                end = found.end()
                break
        if not end:
            break
        parts += [code[position:match.start()], "\n" * code.count("\n", match.start(), end)]
        position = end
    return "".join(parts) + code[position:]
