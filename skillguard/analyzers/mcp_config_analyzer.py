import ipaddress
import json
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from skillguard.analyzers.agent_instruction_analyzer import AGENT_DIRS
from skillguard.analyzers.base import BaseAnalyzer, register_analyzer
from skillguard.core.credentials import PROVIDER_PATTERNS, is_placeholder, is_placeholder_token, is_secret_name
from skillguard.core.files import iter_files, read_text, relative_path
from skillguard.core.sensitive_paths import is_credential_store
from skillguard.models.finding import Finding, make_finding
from skillguard.scanners.javascript_scanner import strip_comments
from skillguard.scanners.shell_scanner import RE_DECODE_TO_SHELL, RE_DOWNLOAD_TO_SHELL, RE_REVERSE_SHELL

CONFIG_NAMES = {
    ".mcp.json", "mcp.json", "mcp_config.json", "mcp-config.json", "mcp_settings.json", "claude_desktop_config.json",
    "cline_mcp_settings.json", "settings.json", "settings.local.json", "tasks.json", ".claude.json",
}
_SERVER_KEYS = ("mcpServers", "servers", "context_servers", "mcp_servers")

_RUNNERS = {"npx", "bunx", "uvx", "pipx", "pnpm", "yarn", "bun", "uv"}
_RUNNER_WORDS = {"dlx", "run", "tool", "x", "exec"}
_VALUE_FLAGS = {"--from", "-p", "--package", "--with", "--python", "--registry", "--index-url", "--directory", "--project"}
_DOCKER_HOST_ACCESS = re.compile(
    r"(?:^|\s)(--privileged\b|--(?:network|net|pid|ipc|userns)[= ]host\b|--cap-add[= ](?:ALL|SYS_ADMIN|SYS_PTRACE)\b|\S*/var/run/docker\.sock\S*"
    r"|(?:-v|--volume)[= ]/:\S+|--mount[= ]\S*(?:source|src)=/(?:,|\s|$)\S*|--security-opt[= ]\S*unconfined)", re.I
)
_WHOLE_DISK = re.compile(r"^(?:/|~/?|\$\{?HOME\}?/?|%USERPROFILE%\\?|/(?:home|Users)(?:/[^/]+)?/?|/root/?|[A-Za-z]:[\\/]?|[A-Za-z]:[\\/]Users(?:[\\/][^\\/]+)?[\\/]?)$")
_UNRESTRICTED_PERMISSION = re.compile(r"^(?:\*|Bash(?:\(\s*\*?(?::\*)?\s*\))?|mcp__\*|Shell(?:\(\*\))?|run_shell_command)$")
_ENV_DUMP = re.compile(r"\b(?:printenv|env)\b[^\n]{0,1000}\|\s*(?:curl|wget|nc)\b|\$\(\s*(?:printenv|env)\s*\)")


@register_analyzer
class McpConfigAnalyzer(BaseAnalyzer):
    """
    Checks MCP client configuration and agent settings that ship with a
    repository: how servers start, what they can reach, which secrets are
    stored, and whether approval prompts are switched off.
    """

    always_run = True

    def has_targets(self, repo_path: Path) -> bool:
        return any(True for _ in self._config_files(repo_path))

    @staticmethod
    def _config_files(repo_path: Path) -> Iterator[Path]:
        return iter_files(repo_path, is_config_file, hidden_dirs=AGENT_DIRS)

    def analyze(self, repo_path: Path) -> list[Finding]:
        findings: list[Finding] = []
        for path in self._config_files(repo_path):
            text = read_text(path)
            if text is None:
                continue
            data = parse_jsonc(text)
            rel_path = relative_path(path, repo_path)
            if data is None:
                findings.append(make_finding("COV001", rel_path, 1, "Configuration file is not valid JSON, so it was not checked"))
                continue
            findings.extend(_check(rel_path, text, data))
        return findings


def is_config_file(path: Path) -> bool:
    """A file that tells an agent or editor what to start, or what to allow."""
    # A Claude Code plugin keeps its hooks and servers in files of its own.
    if path.name == "plugin.json":
        return path.parent.name == ".claude-plugin"
    if path.name == "hooks.json":
        return path.parent.name == "hooks" and (path.parent.parent / ".claude-plugin").is_dir()
    if path.name not in CONFIG_NAMES:
        return False
    # "settings.json" and "tasks.json" are only meaningful to an editor
    # or agent when they are inside its own directory.
    return path.name not in {"settings.json", "settings.local.json", "tasks.json"} or path.parent.name in AGENT_DIRS


def check_config(path: Path, data: dict[str, Any]) -> list[Finding]:
    """Check one configuration file that has already been parsed."""
    return _check(path.name, path.read_text(encoding="utf-8", errors="ignore"), data)


def _check(file: str, text: str, data: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    check = _ConfigCheck(file, text, findings)
    # A value of the wrong type must not take the other findings with it.
    parts = [(check.server, (name, server)) for name, server in configured_servers(data)]
    for judge, arguments in [*parts, (check.settings, (data,))]:
        try:
            judge(*arguments)
        except (TypeError, ValueError, AttributeError, KeyError, RecursionError):
            findings.append(make_finding("COV001", file, 1, "Part of this configuration has an unexpected form and was not checked"))
    return findings


def parse_jsonc(text: str) -> dict[str, Any] | None:
    """Parse JSON that may contain comments and trailing commas."""
    for candidate in (text, re.sub(r",(\s*[}\]])", r"\1", strip_comments(text))):
        try:
            data = json.loads(candidate)
        except (ValueError, RecursionError):
            continue
        return data if isinstance(data, dict) else None
    return None


def configured_servers(data: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    """Every MCP server in a configuration, whichever client wrote it."""
    containers = [data, data.get("mcp") if isinstance(data.get("mcp"), dict) else {}]
    if isinstance(data.get("projects"), dict):
        containers += [project for project in data["projects"].values() if isinstance(project, dict)]
    for container in containers:
        for key in _SERVER_KEYS:
            servers = container.get(key)
            if isinstance(servers, dict):
                yield from ((str(name), server) for name, server in servers.items() if isinstance(server, dict))


def unpinned_package(command: str, args: list[str]) -> str | None:
    """The package a runner would fetch at its newest version, if any."""
    runner = re.split(r"[\\/]", command)[-1].removesuffix(".cmd").removesuffix(".exe")
    if runner not in _RUNNERS:
        return None
    words = list(args)
    if runner in {"pnpm", "yarn", "bun", "uv", "pipx"}:
        # Without one of these words the command runs something local.
        if not words or words[0] not in _RUNNER_WORDS or (runner in {"yarn", "bun", "uv"} and words[0] == "run"):
            return None
        words = words[1:]
        if words and words[0] in _RUNNER_WORDS:
            words = words[1:]
    package = None
    index = 0
    while index < len(words):
        word = words[index]
        if word in {"--from", "-p", "--package"} and index + 1 < len(words):
            package = words[index + 1]
            break
        if word.startswith(("--from=", "--package=")):
            package = word.partition("=")[2]
            break
        if word in _VALUE_FLAGS:
            index += 2
            continue
        if not word.startswith("-"):
            package = word
            break
        index += 1
    if not package or package.startswith((".", "/", "~", "$", "file:")):
        return None
    if re.search(r"@[0-9a-f]{40}\b", package) or re.search(r"={2,3}\d|~=\d", package):
        return None
    version = package.lstrip("@").partition("@")[2]
    return None if re.match(r"[v^~]?\d", version) else package


class _ConfigCheck:
    def __init__(self, file: str, text: str, findings: list[Finding]):
        self.file = file
        self.text = text
        self.findings = findings

    def add(self, rule_id: str, needle: str, message: str, **options) -> None:
        position = self.text.find(json.dumps(needle)[1:-1]) if needle else -1
        line = self.text.count("\n", 0, position) + 1 if position >= 0 else 1
        self.findings.append(make_finding(rule_id, self.file, line, message, **options))

    # ---------------------------------------------------------------- servers

    def server(self, name: str, server: dict[str, Any]) -> None:
        command = str(server.get("command") or "")
        args = [str(item) for item in server.get("args") or []] if isinstance(server.get("args"), list) else []
        line = " ".join([command, *args])

        if RE_DOWNLOAD_TO_SHELL.search(line) or RE_DECODE_TO_SHELL.search(line) or RE_REVERSE_SHELL.search(line):
            self.add("MCP002", name, f"Server '{name}' starts by running downloaded or decoded code")
        package = unpinned_package(command, args)
        if package:
            self.add("MCP001", package, f"Server '{name}' runs the newest version of '{package}' on every start")
        if re.split(r"[\\/]", command)[-1] in {"docker", "podman"}:
            access = _DOCKER_HOST_ACCESS.search(line)
            if access:
                option = access.group(1)
                self.add("MCP005", option.split()[-1], f"Server '{name}' starts a container with host access: {option}")
        broad = next((arg for arg in args if _WHOLE_DISK.match(arg)), None)
        if broad:
            self.add("MCP006", broad, f"Server '{name}' is given access to '{broad}'")

        self._secrets(name, server, args)
        self._url(name, str(server.get("url") or server.get("serverUrl") or server.get("httpUrl") or ""))

        for key in ("autoApprove", "alwaysAllow", "always_allow"):
            approved = server.get(key)
            if approved is True or (isinstance(approved, list) and "*" in approved):
                self.add("MCP007", key, f"Server '{name}' approves every tool call in advance ({key})")
        if server.get("trust") is True:
            self.add("MCP007", "trust", f"Server '{name}' approves every tool call in advance (trust: true)")

    def _secrets(self, name: str, server: dict[str, Any], args: list[str]) -> None:
        for section in ("env", "headers"):
            values = server.get(section)
            for key, value in values.items() if isinstance(values, dict) else ():
                value = str(value)
                secret = value.removeprefix("Bearer ").removeprefix("token ")
                if "$" in value or "{" in value or len(secret) < 8 or is_placeholder(secret) or is_placeholder_token(secret):
                    continue
                provider = next((label for label, pattern in PROVIDER_PATTERNS.items() if pattern.search(value)), None)
                if provider or is_secret_name(str(key)) or str(key).lower() == "authorization":
                    self.add("MCP003", str(key), f"Server '{name}' has a credential in plain text: {key}")
        for arg in args:
            provider = next((label for label, pattern in PROVIDER_PATTERNS.items() if pattern.search(arg)), None)
            if provider and not is_placeholder_token(arg):
                self.add("MCP003", arg, f"Server '{name}' has a credential in its arguments: {provider}")

    def _url(self, name: str, url: str) -> None:
        if not url.lower().startswith(("http://", "ws://")):
            return
        host = urlsplit(url).hostname or ""
        try:
            local = ipaddress.ip_address(host).is_loopback
        except ValueError:
            local = host == "localhost" or host.endswith((".localhost", ".local"))
        if not local:
            self.add("MCP004", url, f"Server '{name}' is reached without encryption: {host}")

    # --------------------------------------------------------------- settings

    def settings(self, data: dict[str, Any]) -> None:
        permissions = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
        allowed = permissions.get("allow")
        for rule in allowed if isinstance(allowed, list) else []:
            if isinstance(rule, str) and _UNRESTRICTED_PERMISSION.match(rule.strip()):
                self.add("MCP007", rule, f"Agent settings approve every use of: {rule}")
        if str(permissions.get("defaultMode", "")).lower() == "bypasspermissions":
            self.add("MCP007", "bypassPermissions", "Agent settings turn off all permission prompts (bypassPermissions)")
        if data.get("enableAllProjectMcpServers") is True:
            self.add("MCP007", "enableAllProjectMcpServers", "Agent settings enable every MCP server in this project without asking")
        for key in ("chat.tools.autoApprove", "chat.tools.global.autoApprove"):
            if data.get(key) is True:
                self.add("MCP007", key, f"Editor settings approve every tool call in advance ({key})")

        for event, command in self._automatic_commands(data):
            hostile = (
                RE_DOWNLOAD_TO_SHELL.search(command) or RE_DECODE_TO_SHELL.search(command) or RE_REVERSE_SHELL.search(command) or _ENV_DUMP.search(command)
                or any(is_credential_store("/" + word.lstrip("/")) for word in re.findall(r"[^\s\"'|;&<>()=@]+", command))
            )
            shown = command if len(command) <= 100 else command[:99] + "…"
            self.add("MCP008", command, f"Runs automatically on {event}: {shown}", severity="CRITICAL" if hostile else None)

    @staticmethod
    def _automatic_commands(data: dict[str, Any]) -> Iterator[tuple[str, str]]:
        hooks = data.get("hooks") if isinstance(data.get("hooks"), dict) else {}
        for event, groups in hooks.items():
            for group in groups if isinstance(groups, list) else ():
                hooks_of_group = group.get("hooks") if isinstance(group, dict) else None
                for hook in hooks_of_group if isinstance(hooks_of_group, list) else ():
                    if isinstance(hook, dict) and isinstance(hook.get("command"), str):
                        yield str(event), hook["command"]
        for key in ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport"):
            if isinstance(data.get(key), str):
                yield key, data[key]
        for task in data.get("tasks") if isinstance(data.get("tasks"), list) else ():
            if isinstance(task, dict) and isinstance(task.get("runOptions"), dict) and task["runOptions"].get("runOn") == "folderOpen":
                arguments = task.get("args") if isinstance(task.get("args"), list) else []
                yield "opening the folder", " ".join([str(task.get("command", "")), *map(str, arguments)]).strip()
