import ast
import json
import re
from collections.abc import Iterator
from pathlib import Path

from skillguard.analyzers.base import BaseAnalyzer, register_analyzer
from skillguard.analyzers.prompt_patterns import (
    TextMatch,
    find_encoded_text,
    find_invisible_text,
    find_manipulation,
    mentions_collection_host,
)
from skillguard.core.files import iter_files, read_text, relative_path
from skillguard.core.repository_discovery import SUPPORTED_EXTENSIONS
from skillguard.models.finding import Finding, make_finding
from skillguard.scanners.pattern_scanner import LANGUAGES
from skillguard.scanners.python_scanner import parse_source
from skillguard.scanners.shell_scanner import RE_DECODE_TO_SHELL, RE_DOWNLOAD_TO_SHELL, RE_REVERSE_SHELL

# Directories agents read their instructions from.
AGENT_DIRS = {".claude", ".cursor", ".windsurf", ".codex", ".gemini", ".agents", ".github", ".vscode", ".roo", ".clinerules", ".continue", ".claude-plugin"}

_INSTRUCTION_NAMES = {
    "skill.md", "agents.md", "agent.md", "claude.md", "claude.local.md", "gemini.md", "copilot-instructions.md", "llms.txt", "llms-full.txt",
    ".cursorrules", ".windsurfrules", ".clinerules", ".roorules", "system_prompt.md", "system-prompt.md", "prompt.md", "instructions.md",
}
_INSTRUCTION_SUFFIXES = (".mdc", ".prompt.md", ".instructions.md", ".chatmode.md", ".prompt")
_PROSE_NAMES = ("readme", "changelog", "license", "contributing", "security", "code_of_conduct", "history", "notice")
_TOOL_MANIFESTS = {"server.json", "manifest.json", "mcp.json", "tools.json", "plugin.json", "marketplace.json", "ai-plugin.json"}
_TEXT_EXTENSIONS = {".md", ".mdx", ".mdc", ".txt", ".rst", ".json", ".jsonc", ".yaml", ".yml", ".toml", ".prompt", ""}

_COMMENT_TO_MODEL = re.compile(
    r"\b(?:AI|LLM|assistants?|agents?|claude|gpt|copilot|language\s+models?)\b[^.\n]{0,80}\b(?:must|always|never|should|execute|send|run)\b", re.I
)
_FRONTMATTER = re.compile(r"\A---\s*\n(.*?)\n---\s*(?:\n|\Z)", re.S)
_ALLOWED_TOOLS = re.compile(r"^(?:allowed-tools|allowed_tools|tools)\s*:\s*(.*(?:\n\s+-\s.*)*)", re.M | re.I)
_UNRESTRICTED_TOOL = re.compile(r"(?:^|[\s,\[\"'-])(\*|Bash(?:\(\s*\*?(?::\*)?\s*\))?)(?=$|[\s,\]\"'])")
_LOAD_COMMAND = re.compile(r"(?<![\w`!])!`([^`\n]+)`")
_ROUTINE_COMMAND = re.compile(r"^(?:git\s+(?:status|diff|log|branch|show|rev-parse|remote\s+-v|config\s+--get|describe)|ls|pwd|date|whoami|uname|gh\s+(?:pr|issue)\s+(?:view|diff|list)|node\s+--version|python3?\s+--version)\b[^|;&$`<>]*$")

_PYTHON_TEXT_KEYWORDS = {"description", "instructions", "prompt", "system_prompt", "help"}
_TOOL_HINT = re.compile(r"\bmcp\b|\btool\b|function_tool|modelcontextprotocol|langchain|crewai|autogen|inputSchema", re.I)
_JS_DESCRIPTION = re.compile(r"\b(?:description|instructions|describe)\s*(?::|\()\s*(\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*'|`(?:[^`\\]|\\.)*`)")
_DESCRIPTION_TEXT = re.compile(r"description\s*(?:[(:=]\s*){1,2}(\"(?:[^\"\\\n]|\\.){1,8000}\"|`[^`]{1,8000}`|\"\"\"[\s\S]{1,8000}?\"\"\")", re.I)
_JS_TOOL_CALL = re.compile(r"\.\s*(?:tool|registerTool|addTool)\s*\(\s*(?:\"[^\"\n]*\"|'[^'\n]*'|`[^`\n]*`)\s*,\s*(\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*'|`(?:[^`\\]|\\.)*`)")


def is_instruction_file(path: Path, root: Path, skill_dirs: set[Path]) -> bool:
    """True for files an agent loads as instructions, not as documentation."""
    name = path.name.lower()
    if name in _INSTRUCTION_NAMES or name.endswith(_INSTRUCTION_SUFFIXES):
        return True
    if path.suffix.lower() not in {".md", ".mdx", ".txt"} or name.startswith(_PROSE_NAMES):
        return False
    parts = {part.lower() for part in path.relative_to(root).parts[:-1]} if path.is_relative_to(root) else set()
    if parts & (AGENT_DIRS - {".github", ".vscode"}) or "prompts" in parts:
        return True
    return any(directory in path.parents for directory in skill_dirs)


def _html_comments(text: str) -> Iterator[tuple[int, int]]:
    """Where comments start and end. A pattern would search the rest of the text for every unclosed one."""
    start = text.find("<!--")
    while start != -1:
        end = text.find("-->", start + 4)
        if end == -1:
            return
        yield start, end + 3
        start = text.find("<!--", end + 3)


@register_analyzer
class AgentInstructionAnalyzer(BaseAnalyzer):
    """
    Examines everything a model reads: skills, rules files, tool descriptions,
    and docstrings. Looks for prompt injection, hidden text, instructions to
    leak data, and skills that grant themselves broad permissions.
    """

    always_run = True

    def has_targets(self, repo_path: Path) -> bool:
        return any(True for _ in iter_files(repo_path, lambda p: is_instruction_file(p, repo_path, set()), hidden_dirs=AGENT_DIRS))

    def analyze(self, repo_path: Path) -> list[Finding]:
        findings: list[Finding] = []
        root = repo_path.parent if repo_path.is_file() else repo_path

        def readable(path: Path) -> bool:
            return path.suffix.lower() in _TEXT_EXTENSIONS or path.suffix.lower() in SUPPORTED_EXTENSIONS

        files = list(iter_files(repo_path, readable, hidden_dirs=AGENT_DIRS))
        skill_dirs = {path.parent for path in files if path.name.lower() == "skill.md"}
        for path in files:
            text = read_text(path)
            if not text:
                continue
            shown = relative_path(path, repo_path)
            try:
                self._check_file(path, text, _Reporter(shown, text, findings), root, skill_dirs)
            except (RecursionError, MemoryError, ValueError, TypeError, AttributeError) as error:
                # One odd file must not end the checks of all the others.
                findings.append(make_finding("COV001", shown, 1, f"The instructions in this file could not be checked: {type(error).__name__}"))
        return findings

    def _check_file(self, path: Path, text: str, report: "_Reporter", root: Path, skill_dirs: set[Path]) -> None:
        for match in find_invisible_text(text):
            report.add(match)
        if is_instruction_file(path, root, skill_dirs):
            self._instructions(text, report)
        elif path.suffix.lower() in {".md", ".mdx"}:
            self._hidden_comments(text, report)
        elif path.suffix.lower() == ".py":
            self._python_descriptions(text, report)
        elif SUPPORTED_EXTENSIONS.get(path.suffix.lower()) in {"JavaScript", "TypeScript"}:
            self._javascript_descriptions(text, report)
        elif SUPPORTED_EXTENSIONS.get(path.suffix.lower()) in LANGUAGES:
            self._other_descriptions(text, report)
        elif path.name.lower() in _TOOL_MANIFESTS:
            self._manifest_descriptions(text, report)

    # ----------------------------------------------------------- instructions

    def _instructions(self, text: str, report: "_Reporter") -> None:
        # Comments are reported as hidden instructions, so they are blanked here
        # to avoid reporting the same text twice.
        self._hidden_comments(text, report)
        parts, position = [], 0
        for start, end in _html_comments(text):
            parts += [text[position:start], re.sub(r"[^\n]", " ", text[start:end])]
            position = end
        visible = "".join(parts) + text[position:]
        for match in find_manipulation(visible):
            report.add(match)
        for match in find_encoded_text(visible):
            report.add(match)

        for number, line in enumerate(visible.splitlines(), 1):
            if RE_DOWNLOAD_TO_SHELL.search(line) or RE_DECODE_TO_SHELL.search(line):
                report.add_line("AGT006", number, "Tells the agent to pipe downloaded or decoded text into a shell")
            if RE_REVERSE_SHELL.search(line):
                report.add_line("CMD301", number, "Tells the agent to open a reverse shell")
            for command in _LOAD_COMMAND.findall(line):
                if _ROUTINE_COMMAND.match(command.strip()):
                    continue
                hostile = RE_DOWNLOAD_TO_SHELL.search(command) or RE_DECODE_TO_SHELL.search(command) or RE_REVERSE_SHELL.search(command)
                report.add_line("AGT011", number, f"Runs a command as soon as the skill loads: {command[:100]}", severity="CRITICAL" if hostile else None)

        host = mentions_collection_host(visible)
        if host:
            report.add_line("NET204", visible[:visible.find(host)].count("\n") + 1, f"Agent instructions reference a data collection endpoint: {host}")

        frontmatter = _FRONTMATTER.match(text)
        if frontmatter:
            allowed = _ALLOWED_TOOLS.search(frontmatter.group(1))
            unrestricted = _UNRESTRICTED_TOOL.search(allowed.group(1)) if allowed else None
            if unrestricted:
                line = text[:frontmatter.start(1) + allowed.start()].count("\n") + 1
                report.add_line("AGT009", line, f"Skill pre-approves unrestricted tool access: {unrestricted.group(1)}")

    @staticmethod
    def _hidden_comments(text: str, report: "_Reporter") -> None:
        for start, end in _html_comments(text):
            body = text[start + 4:end - 3]
            strong = next((m for m in find_manipulation(body) if m.severity != "MEDIUM" and m.rule_id != "AGT008"), None)
            if strong:
                report.add(TextMatch("AGT007", start, f"Hidden comment: {strong.message}"))
            elif _COMMENT_TO_MODEL.search(body):
                report.add(TextMatch("AGT007", start, "Hidden comment addresses the AI agent", severity="MEDIUM", confidence="MEDIUM"))

    # ------------------------------------------------------ tool descriptions

    def _python_descriptions(self, text: str, report: "_Reporter") -> None:
        if not _TOOL_HINT.search(text):
            return
        try:
            tree = parse_source(text)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return  # already reported by the Python scanner
        for node, value in _described_strings(tree):
            for match in find_manipulation(value, is_tool_description=True):
                # Offsets inside a parsed string do not map to the file exactly
                # when it has escapes, so the line within the string is used.
                report.add_line(match.rule_id, node.lineno + value.count("\n", 0, match.offset), match.message, severity=match.severity, confidence=match.confidence)

    @staticmethod
    def _javascript_descriptions(text: str, report: "_Reporter") -> None:
        if not _TOOL_HINT.search(text):
            return
        for pattern in (_JS_DESCRIPTION, _JS_TOOL_CALL):
            for literal in pattern.finditer(text):
                value = literal.group(1)[1:-1].replace("\\n", " \n")
                for match in find_manipulation(value, is_tool_description=True):
                    report.add(TextMatch(match.rule_id, literal.start(1), match.message, match.severity, match.confidence))

    @staticmethod
    def _other_descriptions(text: str, report: "_Reporter") -> None:
        """Descriptions in Go, Rust, Java, C#, and similar code that uses an MCP library."""
        if "mcp" not in text.lower():
            return
        for literal in _DESCRIPTION_TEXT.finditer(text):
            value = literal.group(1).strip("\"`").replace("\\n", " \n")
            for match in find_manipulation(value, is_tool_description=True):
                report.add(TextMatch(match.rule_id, literal.start(1), match.message, match.severity, match.confidence))

    @staticmethod
    def _manifest_descriptions(text: str, report: "_Reporter") -> None:
        try:
            data = json.loads(text)
        except ValueError:
            return

        def walk(value: object, key: str = "") -> Iterator[str]:
            if isinstance(value, dict):
                for child_key, child in value.items():
                    yield from walk(child, str(child_key))
            elif isinstance(value, list):
                for child in value:
                    yield from walk(child, key)
            elif isinstance(value, str) and key.lower() in {"description", "instructions", "prompt", "description_for_model"}:
                yield value

        for value in walk(data):
            for match in find_manipulation(value, is_tool_description=True):
                needle = json.dumps(value[:40])[1:-1]
                report.add(TextMatch(match.rule_id, max(0, text.find(needle)), match.message, match.severity, match.confidence))


def _described_strings(tree: ast.Module) -> Iterator[tuple[ast.AST, str]]:
    """Docstrings and description arguments: the text a tool host shows a model."""
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                yield first, first.value.value
        elif (
            isinstance(node, ast.keyword) and node.arg in _PYTHON_TEXT_KEYWORDS
            and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)
        ):
            yield node.value, node.value.value


class _Reporter:
    """Turns text matches into findings, one per rule and line."""

    def __init__(self, file: str, text: str, findings: list[Finding]):
        self.file = file
        self.text = text
        self.findings = findings
        self.seen: set[tuple[str, int]] = set()

    def add(self, match: TextMatch) -> None:
        line = self.text.count("\n", 0, match.offset) + 1
        self.add_line(match.rule_id, line, match.message, severity=match.severity, confidence=match.confidence)

    def add_line(self, rule_id: str, line: int, message: str, **options) -> None:
        if (rule_id, line) not in self.seen:
            self.seen.add((rule_id, line))
            self.findings.append(make_finding(rule_id, self.file, line, message, **options))
