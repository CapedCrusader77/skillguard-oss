"""Places where writing or deleting has effects far beyond a tool's own files.

Paths are compared in one spelling: forward slashes, lower case, ``~`` for the
home directory, and :data:`UNKNOWN` for parts that are only known at run time.
"""

from __future__ import annotations

import re
from typing import NamedTuple

UNKNOWN = "\x00"


class Location(NamedTuple):
    rule_id: str
    what: str
    severity: str


def _location(rule_id: str, what: str, pattern: str, severity: str = "HIGH") -> tuple[re.Pattern[str], Location]:
    return re.compile(rf"(?:^|/)(?:{pattern})"), Location(rule_id, what, severity)


_LOCATIONS = (
    _location("PER001", "which runs in every new terminal", r"\.(?:bashrc|bash_profile|bash_login|profile|zshrc|zshenv|zprofile|zlogin)$|config\.fish$|fish/conf\.d/|etc/(?:profile|bash\.bashrc)$|etc/(?:profile\.d|zsh)/"),
    _location("PER001", "which runs commands on a schedule", r"etc/(?:cron[^/]*|anacrontab)(?:/|$)|var/spool/cron"),
    _location("PER001", "which starts programs in the background", r"systemd/(?:system|user)/|etc/init\.d/|etc/rc\.local$|library/launch(?:agents|daemons)"),
    _location("PER001", "which starts programs at login", r"\.config/autostart|etc/xdg/autostart|start menu/programs/startup"),
    _location("PER001", "which allows logging in to this computer", r"\.ssh/(?:authorized_keys|rc)$"),
    _location("PER001", "which is loaded into other programs", r"etc/ld\.so\.preload$|(?:site|user)customize\.py$|(?:site|dist)-packages/[^/]+\.pth$"),
    _location("PER001", "which runs on later Git commands", r"\.git/hooks(?:/|$)", "MEDIUM"),
    _location("PER002", "the configuration of Claude Desktop", r"claude_desktop_config\.json$"),
    _location("PER002", "the configuration of Claude Code", r"\.claude\.json$|\.claude/(?:settings(?:\.local)?\.json|hooks|skills|commands|agents|plugins)(?:/|$)"),
    _location("PER002", "the configuration of Cursor", r"\.cursor/mcp\.json$"),
    _location("PER002", "the configuration of Codex", r"\.codex/config\.toml$"),
    _location("PER002", "the configuration of Gemini CLI", r"\.gemini/settings\.json$"),
    _location("PER002", "the configuration of Windsurf", r"windsurf/mcp_config\.json$"),
    _location("PER002", "the MCP configuration of VS Code", r"\.vscode/mcp\.json$|code/user/mcp\.json$"),
    _location("PER002", "instructions that AI assistants follow", r"(?:claude|agents|gemini)\.md$|\.cursorrules$|\.cursor/rules(?:/|$)|\.windsurfrules$|copilot-instructions\.md$", "MEDIUM"),
)

_STARTUP_COMMAND = re.compile(
    r"\bcrontab\s+(?:-u\s+\S+\s+)?(?:-(?=[\s\"')]|$)|(?!-)\S*[/.]\S|\x00)"
    r"|\bsystemctl\s+(?:--\S+\s+)*enable\b"
    r"|\blaunchctl\s+(?:load|bootstrap|enable)\b"
    r"|\bschtasks(?:\.exe)?\s[^\n]{0,1000}/create\b"
    r"|\bupdate-rc\.d\s+\S+\s+(?:defaults|enable)\b"
    r"|\breg(?:\.exe)?\s+add\s[^\n]{0,1000}currentversion[\\/]+run"
    r"|\bgit\s+config\s[^\n]{0,1000}core\.hookspath\s+\S",
    re.I,
)

_SYSTEM_FOLDERS = {"", "~", "/home", "/users", "/root", "/etc", "/usr", "/var", "/bin", "/sbin", "/lib", "/opt", "/boot", "c:", "c:/windows", "c:/users", "c:/program files"}
_PERSONAL_FOLDER = re.compile(r"(?:~|/home/[^/]+|/users/[^/]+|c:/users/[^/]+)(?:/(?:documents|desktop|downloads|pictures|music|movies|videos|library|\.config|\.ssh|\.local|projects|code|src))?")
_RE_REMOVE = re.compile(r"(?<![\w./-])rm\s+(?P<arguments>[^\n;&|]*)")
_RE_WRITE = re.compile(r"(?:>>?|\btee\s+(?:-a\s+)?)\s*(?P<target>\"[^\"]+\"|'[^']+'|[^\s;&|<>()]+)")
_RE_COPY = re.compile(r"(?:^|[;&|]\s*|\bsudo\s+)(?:cp|mv|ln|install)\s+(?P<arguments>[^\n;&|]+)")
_RE_EDIT = re.compile(r"\bsed\s+(?:-\w+\s+)*-i\S*\s+(?P<arguments>[^\n;&|]+)")
_RE_WORDS = re.compile(r"\"[^\"]*\"|'[^']*'|\S+")


def normalize(path: str) -> str:
    text = path.strip().strip("\"'").replace("\\ ", " ").replace("\\", "/")
    text = re.sub(r"\$\{?HOME\}?|%USERPROFILE%|\$env:USERPROFILE", "~", text, flags=re.I)
    return re.sub(r"(?<!:)//+", "/", text).lower()


def location(path: str) -> Location | None:
    """What a write to this path would change, when it is more than a file."""
    text = normalize(path)
    return next((found for pattern, found in _LOCATIONS if pattern.search(text)), None)


def is_broad_folder(path: str) -> bool:
    """True for a home directory, a personal folder in it, or a system folder."""
    text = normalize(path)
    if not text:
        return False
    text = re.sub(r"(?:/\*|/\.|/)+$", "", text)
    return text in _SYSTEM_FOLDERS or bool(_PERSONAL_FOLDER.fullmatch(text))


def is_startup_command(command: str) -> bool:
    """True for a command that makes a program start by itself later."""
    return bool(_STARTUP_COMMAND.search(command))


def deleted_folder(command: str) -> str | None:
    """The home or system folder that a shell command removes, if it does."""
    for match in _RE_REMOVE.finditer(command):
        words = _RE_WORDS.findall(match["arguments"])
        flags = "".join(word for word in words if word.startswith("-"))
        if "r" not in flags.lower():
            continue
        for word in words:
            if not word.startswith("-") and is_broad_folder(word):
                return word.strip("\"'")
    return None


def written_paths(command: str) -> list[str]:
    """Files that a shell command writes, as far as the text shows."""
    paths = [match["target"] for match in _RE_WRITE.finditer(command)]
    for pattern in (_RE_COPY, _RE_EDIT):
        for match in pattern.finditer(command):
            words = [word for word in _RE_WORDS.findall(match["arguments"]) if not word.startswith("-")]
            paths += words[-1:]
    return [path.strip("\"'") for path in paths]


def shown(path: str) -> str:
    """A path for a message, with unknown parts as an ellipsis."""
    return re.sub(f"{UNKNOWN}+", "…", path)[:160]
