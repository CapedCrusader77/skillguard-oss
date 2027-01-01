"""Check what is already installed: MCP servers and skills of local AI apps.

Reads the configuration files of known clients below a home directory. Nothing
is started or changed. Published packages are only downloaded when asked for.
"""

from __future__ import annotations

import os
import re
import sys
import tomllib
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from skillguard.analysis.models import BehaviorProfile
from skillguard.analyzers.mcp_config_analyzer import check_config, configured_servers, parse_jsonc
from skillguard.core.files import read_text
from skillguard.core.registries import PackageSpec
from skillguard.engine import ScanError, ScanOptions, build_report, report_for_findings, scan
from skillguard.models.finding import make_finding
from skillguard.models.report import Report, RepositoryReport
from skillguard.sources import open_source

# State files such as ~/.claude.json also hold history and grow large.
_CONFIG_LIMIT = 50 * 1024 * 1024

TARGET = "Installed MCP servers and skills"
TARGET_WITH_PACKAGES = "Installed MCP servers and skills, with their packages"


@dataclass(frozen=True)
class Client:
    name: str
    configs: tuple[str, ...] = ()
    skills: tuple[str, ...] = ()


def known_clients(platform: str = sys.platform) -> tuple[Client, ...]:
    """Files and folders relative to the home directory."""
    if platform == "darwin":
        data = "Library/Application Support"
    elif platform.startswith("win"):
        data = "AppData/Roaming"
    else:
        data = ".config"
    return (
        Client("Claude Desktop", (f"{data}/Claude/claude_desktop_config.json",)),
        Client("Claude Code", (".claude.json", ".claude/settings.json", ".claude/settings.local.json"), (".claude/skills",)),
        Client("Cursor", (".cursor/mcp.json",), (".cursor/skills",)),
        Client("VS Code", (f"{data}/Code/User/mcp.json", f"{data}/Code/User/settings.json")),
        Client("Windsurf", (".codeium/windsurf/mcp_config.json",)),
        Client("Codex", (".codex/config.toml",), (".codex/skills",)),
        Client("Gemini CLI", (".gemini/settings.json",), (".gemini/skills",)),
        Client("Cline", (f"{data}/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",)),
        Client("Zed", (f"{data}/zed/settings.json" if platform != "darwin" else ".config/zed/settings.json",)),
        Client("Shared", (), (".agents/skills",)),
    )


@dataclass
class ConfiguredServer:
    client: str
    name: str
    package: PackageSpec | None
    remote: str = ""


@dataclass
class Inventory:
    configs: list[tuple[str, Path]] = field(default_factory=list)
    skills: list[tuple[str, Path]] = field(default_factory=list)
    servers: list[ConfiguredServer] = field(default_factory=list)
    unreadable: list[tuple[str, Path]] = field(default_factory=list)


def take_inventory(home: Path, platform: str = sys.platform) -> Inventory:
    """Find configuration files, servers, and skills without judging them."""
    inventory = Inventory()
    for client in known_clients(platform):
        for relative in client.configs:
            path = home / relative
            if not path.is_file():
                continue
            data = _load(path)
            if data is None:
                inventory.unreadable.append((client.name, path))
                continue
            inventory.configs.append((client.name, path))
            for name, server in configured_servers(data):
                inventory.servers.append(ConfiguredServer(
                    client.name, name, package_of(server), str(server.get("url") or server.get("serverUrl") or server.get("httpUrl") or ""),
                ))
        for relative in client.skills:
            folder = home / relative
            if folder.is_dir():
                inventory.skills += [(client.name, path) for path in sorted(folder.iterdir()) if path.is_dir() and (path / "SKILL.md").is_file()]
    return inventory


def _load(path: Path) -> dict[str, Any] | None:
    text = read_text(path, limit=_CONFIG_LIMIT)
    if text is None:
        return None
    if path.suffix == ".toml":
        try:
            return tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            return None
    return parse_jsonc(text) if text.strip() else {}


def package_of(server: dict[str, Any]) -> PackageSpec | None:
    """The published package that a server's start command downloads, if any."""
    command = re.split(r"[\\/]", str(server.get("command") or ""))[-1].lower().removesuffix(".cmd").removesuffix(".exe")
    args = [str(item) for item in server.get("args") or []] if isinstance(server.get("args"), list) else []
    if command == "cmd" and len(args) > 1 and args[0].lower() == "/c":
        command, args = args[1].lower().removesuffix(".cmd"), args[2:]
    registry = {"npx": "npm", "bunx": "npm", "pnpx": "npm", "uvx": "pypi", "pipx": "pypi"}.get(command)
    if command in {"pnpm", "yarn"} and args[:1] == ["dlx"]:
        registry, args = "npm", args[1:]
    elif command == "uv" and args[:2] == ["tool", "run"]:
        registry, args = "pypi", args[2:]
    elif command == "pipx":
        args = args[1:] if args[:1] == ["run"] else []
    if registry is None:
        return None

    word = None
    skip = False
    for index, arg in enumerate(args):
        if skip:
            skip = False
        elif arg in {"--from", "-p", "--package"} and index + 1 < len(args):
            word = args[index + 1]
            break
        elif arg in {"--with", "--python", "--registry", "--index-url"}:
            skip = True
        elif not arg.startswith("-"):
            word = arg
            break
    if registry == "npm":
        match = re.fullmatch(r"(@[\w.~-]+/[\w.~-]+|[\w.~-]+)(?:@([\w.+-]+))?", word or "")
    else:
        match = re.fullmatch(r"([A-Za-z0-9][\w.-]*)(?:\[[\w,.-]*\])?(?:(?:==|@)([\w.+!-]+))?", word or "")
    if not match or (word or "").startswith("."):
        return None
    version = match.group(2)
    # "latest" and ranges mean whatever is newest today.
    return PackageSpec(registry, match.group(1), version if version and re.match(r"\d", version) else None)


def audit(
    home: Path,
    *,
    packages: bool = False,
    platform: str = sys.platform,
    progress: Callable[[str], None] = lambda message: None,
    warning: Callable[[str], None] = lambda message: None,
) -> tuple[Report | None, Inventory]:
    """Judge everything in the inventory; None when nothing is installed."""
    inventory = take_inventory(home, platform)
    results: list[RepositoryReport] = []
    files = 0

    def shown(path: Path) -> str:
        try:
            return "~/" + path.relative_to(home).as_posix()
        except ValueError:
            return str(path)

    for client, path in inventory.configs:
        progress(f"Checking the configuration of {client}")
        findings = check_config(path, _load(path) or {})
        for finding in findings:
            # Several clients only accept keys inside this file. It is a risk
            # worth knowing, but not a mistake as it is in a shared repository.
            if finding.id == "MCP003":
                finding.severity = "MEDIUM"
            elif finding.id == "MCP008" and finding.severity == "MEDIUM":
                finding.severity = "LOW"  # hooks the user set up themselves
        results.append(report_for_findings(f"{client} configuration", shown(path), findings, path.parent, BehaviorProfile(), "Configuration"))
        files += 1
    for client, path in inventory.unreadable:
        findings = [make_finding("COV001", path.name, 1, "Configuration file is not valid, so it was not checked")]
        results.append(report_for_findings(f"{client} configuration", shown(path), findings, path.parent, BehaviorProfile(), "Configuration"))

    options = ScanOptions(full=True)
    for client, path in inventory.skills:
        progress(f"Checking the skill {path.name}")
        try:
            report = scan(path, options, name=path.name, target=shown(path))
        except ScanError as error:
            warning(f"{path.name}: {error}")
            results.append(_not_checked(path.name, shown(path), f"skill in {client}", error))
            continue
        results += _labelled(report, f"skill in {client}")
        files += report.portfolio_summary.total_files

    if packages:
        for registry_name in _unique_packages(inventory.servers):
            progress(f"Checking the package {registry_name}")
            try:
                with open_source(registry_name) as source:
                    report = scan(source.path, options, name=source.name, target=registry_name, package=source.package)
            except ScanError as error:
                warning(f"{registry_name}: {error}")
                results.append(_not_checked(registry_name, registry_name, "package", error))
                continue
            results += _labelled(report, "package")
            files += report.portfolio_summary.total_files

    if not results:
        return None, inventory
    combined = build_report(results, files, target=TARGET_WITH_PACKAGES if packages else TARGET)
    combined.metadata.kind = "audit"
    return combined, inventory


def _not_checked(name: str, place: str, kind: str, error: ScanError) -> RepositoryReport:
    """An item that nobody looked at must not disappear from the result."""
    finding = make_finding("COV001", place, 1, f"This was not checked: {error}")
    return report_for_findings(name, place, [finding], Path(), BehaviorProfile(), kind.capitalize())


def _labelled(report: Report, kind: str) -> list[RepositoryReport]:
    for repository in report.repositories:
        repository.project_type = f"{repository.project_type}, {kind}"
        # Two installed copies of one skill are two findings, not one.
        for finding in (*repository.findings, *repository.observations):
            finding.fingerprint = finding.compute_fingerprint(scope=repository.path, code=finding.fingerprint)
        # Separate reports are combined, so each needs a place of its own.
        repository.relative_root = os.path.join(repository.name, repository.relative_root).rstrip("/")
    return report.repositories


def _unique_packages(servers: list[ConfiguredServer]) -> Iterator[str]:
    seen = set()
    for server in servers:
        if server.package and server.package not in seen:
            seen.add(server.package)
            separator = "@" if server.package.registry == "npm" else "=="
            yield f"{server.package.registry}:{server.package.name}" + (f"{separator}{server.package.version}" if server.package.version else "")
