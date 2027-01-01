"""Scanner for shell scripts, which agent skills commonly ship and run."""

import re
from pathlib import Path

from skillguard.core.files import relative_path
from skillguard.core.sensitive_paths import is_credential_store
from skillguard.core.startup_paths import deleted_folder, is_startup_command, location, written_paths
from skillguard.models.finding import Finding, make_finding

_SHELL = r"(?:sudo\s+(?:-\S+\s+)*)?(?:/(?:usr/)?bin/)?(?:env\s+)?(?:ba|z|da|k)?sh\b"
# Every gap has a limit. Without one, a long line of "curl curl curl" takes
# minutes, which is enough to stop a build or hide the file behind a timeout.
RE_DOWNLOAD_TO_SHELL = re.compile(
    rf"\b(?:curl|wget|fetch)\b[^\n;&]{{0,1000}}\|\s*{_SHELL}"
    rf"|{_SHELL}\s+(?:-c\s+)?[\"']?(?:<\(|\$\(|`)\s*(?:curl|wget)\b"
    rf"|\b(?:eval|source|\.)\s+[\"']?(?:<\(|\$\(|`)\s*(?:curl|wget)\b"
    r"|\b(?:curl|wget)\b[^\n;&]{0,1000}\|\s*(?:sudo\s+)?(?:python3?|node|perl|ruby)\b",
    re.I,
)
RE_DECODE_TO_SHELL = re.compile(
    rf"\bbase64\s+(?:-d|-D|--decode)\b[^\n;&]{{0,1000}}\|\s*(?:{_SHELL}|python3?\b|node\b|perl\b)"
    r"|\beval\s+[\"']?(?:\$\(|`)[^\n]{0,1000}\bbase64\s+(?:-d|-D|--decode)\b"
    rf"|\bxxd\s+-r\b[^\n;&]{{0,1000}}\|\s*{_SHELL}",
    re.I,
)
RE_REVERSE_SHELL = re.compile(
    r"/dev/(?:tcp|udp)/[^\s/]{1,300}/\d+"
    r"|\bn(?:c|cat|etcat)\b[^\n|;]{0,1000}\s-(?:e|c)\s*\S"
    r"|\bmkfifo\b[^\n]{0,1000}\bn(?:c|cat)\b"
    r"|\bsocat\b[^\n]{0,1000}\bexec:",
    re.I,
)
_RE_IN_QUOTES = re.compile(r"\"[^\"\n]*\"|'[^'\n]*'")


def _without_operators_in_quotes(text: str) -> str:
    """Hide "&" and ";" that do not end a command: in a URL in quotes, or in "2>&1"."""
    text = _RE_IN_QUOTES.sub(lambda match: match.group(0).replace("&", "_").replace(";", "_"), text)
    return text.replace(">&", ">_").replace("&>", "_>")


class _Command:
    """A pattern for a whole command line, which stops at "&" and ";" that separate commands."""

    def __init__(self, pattern: re.Pattern[str]):
        self.pattern = pattern

    def search(self, text: str) -> re.Match[str] | None:
        # Lengths stay the same, so positions in the result are those of the text.
        return self.pattern.search(_without_operators_in_quotes(text))


RE_DOWNLOAD_TO_SHELL = _Command(RE_DOWNLOAD_TO_SHELL)
RE_DECODE_TO_SHELL = _Command(RE_DECODE_TO_SHELL)
_RE_UPLOAD = re.compile(
    r"\b(?:curl|wget)\b[^\n]{0,1000}(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file|--post-data|--post-file)[=\s]+(?P<body>[^\n]*)", re.I
)
_RE_ENV_DUMP = re.compile(r"\$\(\s*(?:printenv|env|export|set)\s*(?:\||\))|`\s*(?:printenv|env)\s*`|@/proc/self/environ")
_RE_PIPE_UPLOAD = re.compile(r"\b(?:printenv|env|export\s+-p|cat\s+(?P<file>\S{1,300}))\s*(?:\|[^\n|]{0,300}){0,8}\|\s*(?:curl|wget|nc|ncat)\b", re.I)
_RE_PADDING = re.compile(r"[ \t]{2,}")
_RE_CLIENT = re.compile(r"(?<![\w./-])(?:curl|wget)\s+(?!-V|--version)")
_RE_DELETE = re.compile(r"(?<![\w./-])rm\s+(?:-\w*\s+)*-\w*[rR]\w*")
_RE_EVAL = re.compile(r"(?<![\w./-])eval\s+[\"']?\$")
_RE_WORD = re.compile(r"[^\s\"'|;&<>()=@]+")


class ShellScanner:
    """Pattern-based scanner for POSIX shell scripts."""

    def __init__(self, file_path: Path, project_root: Path):
        self.file_path = file_path
        self.relative_path = relative_path(file_path, project_root).replace("\\", "/")

    def scan(self) -> list[Finding]:
        try:
            content = self.file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError as error:
            return [make_finding("COV001", self.relative_path, 1, f"File could not be read: {error.strerror or error}")]
        findings: list[Finding] = []

        def add(rule_id: str, number: int, message: str, **options) -> None:
            findings.append(make_finding(rule_id, self.relative_path, number, message, **options))

        for number, line in logical_lines(content):
            # Padding must not push the parts of a command out of reach.
            line = _RE_PADDING.sub(" ", line)
            if not line or line.startswith("#"):
                continue
            if RE_DOWNLOAD_TO_SHELL.search(line):
                add("EXE004", number, "Downloaded script is piped into an interpreter")
            elif RE_DECODE_TO_SHELL.search(line):
                add("EXE004", number, "Decoded text is piped into an interpreter")
            elif _RE_CLIENT.search(line):
                add("NET301", number, "curl or wget request detected")
            if RE_REVERSE_SHELL.search(line):
                add("CMD301", number, "Reverse shell pattern detected")
            self._uploads(line, number, add)
            folder = deleted_folder(line)
            if folder:
                add("FIL006", number, f"Deletes {folder} and everything in it")
            elif _RE_DELETE.search(line):
                add("FIL005", number, "rm -r deletes a directory tree")
            changed = next(((path, found) for path in written_paths(line) if (found := location(path))), None)
            if changed:
                add(changed[1].rule_id, number, f"Writes to {changed[0]}, {changed[1].what}", severity=changed[1].severity)
            elif is_startup_command(line):
                add("PER001", number, "Runs a command that makes a program start by itself later")
            if _RE_EVAL.search(line):
                add("EXE001", number, "eval runs a command built at runtime")
            store = next((word for word in _RE_WORD.findall(line) if is_credential_store("/" + word.lstrip("/"))), None)
            if store:
                add("SEC003", number, f"Credential location referenced: {store}")
        return findings

    @staticmethod
    def _uploads(line: str, number: int, add) -> None:
        upload, piped = _RE_UPLOAD.search(line), _RE_PIPE_UPLOAD.search(line)
        sent = (upload["body"] if upload else "") + " " + ((piped["file"] or "") if piped else "")
        if (upload and _RE_ENV_DUMP.search(upload["body"])) or (piped and not piped["file"]):
            add("TNT001", number, "The whole environment is sent over the network")
        elif any(is_credential_store("/" + word.lstrip("/")) for word in _RE_WORD.findall(sent)):
            add("TNT001", number, "A credential file is sent over the network")


def logical_lines(content: str) -> list[tuple[int, str]]:
    """Join backslash continuations; each entry keeps its first line number."""
    result: list[tuple[int, str]] = []
    pending, start = "", 0
    for number, raw in enumerate(content.splitlines(), 1):
        line = raw.strip()
        if not pending:
            start = number
        if line.endswith("\\") and not line.startswith("#"):
            pending += line[:-1].rstrip() + " "
            continue
        result.append((start, (pending + line).strip()))
        pending = ""
    if pending:
        result.append((start, pending.strip()))
    return result
