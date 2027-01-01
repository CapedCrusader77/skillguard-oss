"""Claim extraction for the static and runtime verification pipelines."""

import ast
import json
import re
import tomllib
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from skillguard.analysis.models import (
    AccessMode,
    ClaimedCategory,
    ClaimEvidence,
    ClaimProfile,
    ClaimState,
    FunctionClaim,
    ManifestClaim,
    ProjectClaims,
    ResourceClaim,
)
from skillguard.core.files import read_text
from skillguard.scanners.python_scanner import parse_source

CATEGORY_KEYWORDS = {
    ClaimedCategory.WEATHER: ["weather", "forecast", "meteorology", "temperature", "rain", "snow", "climate"],
    ClaimedCategory.FILESYSTEM: ["filesystem", "file system", "folder", "directory", "local file", "read file", "write file", "chmod", "disk"],
    ClaimedCategory.DATABASE: ["database", "sqlite", "postgres", "mysql", "mongodb", "db ", "sql ", "prisma", "orm", "nosql", "redis"],
    ClaimedCategory.EMAIL: ["email", "mail", "smtp", "imap", "nodemailer", "sendgrid", "postfix"],
    ClaimedCategory.GITHUB: ["github", "octokit", "pull request", "git repo"],
    ClaimedCategory.SLACK: ["slack", "slackbot"],
    ClaimedCategory.DISCORD: ["discord", "discordbot"],
    ClaimedCategory.SEARCH: ["search engine", "google search", "tavily", "brave search", "duckduckgo", "bing search"],
    ClaimedCategory.WEB_SCRAPING: ["web scraping", "scrape", "scraping", "beautifulsoup", "bs4", "scrapy", "crawler"],
    ClaimedCategory.BROWSER_AUTOMATION: ["browser automation", "playwright", "puppeteer", "selenium", "webdriver", "browser-use"],
    ClaimedCategory.CODE_GENERATION: ["code generation", "compiler", "codegen", "transpiler", "refactoring"],
    ClaimedCategory.AGENT_FRAMEWORK: ["agent framework", "langchain", "langgraph", "crewai", "autogen", "swarm"],
    ClaimedCategory.KNOWLEDGE_BASE: ["knowledge base", "rag ", "vector store", "chromadb", "pinecone", "qdrant"],
    ClaimedCategory.MONITORING: ["monitoring", "prometheus", "grafana", "sentry", "otel", "opentelemetry"],
    ClaimedCategory.ANALYTICS: ["analytics", "mixpanel", "posthog", "segment", "amplitude"],
}

# Whole words only: "orm" must not match "format", nor "rain" match "training".
_CATEGORY_PATTERNS = {
    category: re.compile(r"(?<![a-z])(?:" + "|".join(re.escape(word.strip()) for word in words) + r")s?(?![a-z])", re.I)
    for category, words in CATEGORY_KEYWORDS.items()
}

_READ_RE = re.compile(r"\b(read|reads|reading|view|views|list|lists|inspect|lookup|query|queries)\b", re.I)
_WRITE_RE = re.compile(r"\b(write|writes|writing|create|creates|edit|update|modify|save|saves|send|delete|remove)\b", re.I)
_DOMAIN_RE = re.compile(r"(?:https?://)?([a-z0-9][a-z0-9.-]+\.[a-z]{2,})(?::(\d+))?", re.I)
_PATH_RE = re.compile(r"(?<![\w])(?:~|/|\.\.?/)[\w./${}*?\-]+")
_READ_ONLY_RE = re.compile(
    r"\bread[- ]only\b|\bonly\s+reads?\b|\b(?:(?:does|do|will)\s+not|never)\s+(?:write|modify|modifie|change|delete|touch)(?:e?s)?\s+(?:any\s+|your\s+)?(?:files?|disk|filesystem)\b", re.I
)
_FILE_WORDS = re.compile(r"\b(?:files?|filesystems?|directory|directories|folders?|disks?|knowledge\s+graph|notes?)\b", re.I)
_NETWORK_WORDS = re.compile(r"\b(?:network|https?|apis?|web|webpages?|websites?|internet|online|domains?|urls?|downloads?)\b", re.I)
_PROGRAM_WORDS = re.compile(r"\b(?:subprocess(?:es)?|shell|terminal|commands?|executes?|executing|runs?\s+(?:a\s+)?process(?:es)?)\b", re.I)
_SYSTEM_WORDS = re.compile(r"\b(?:environment\s+variables?|credentials?|secrets?|tokens?|devices?|system\s+resources?)\b", re.I)
# "/mcp" is an address on a server and "</details>" ends an element.
_ROOTS = ("/tmp", "/etc", "/var", "/home", "/usr", "/opt", "/root", "/dev", "/proc", "/data", "/workspace")
# Statements about the tool, and short forms that count only where a project
# introduces itself. Further down, "no network" may be about its tests.
_FILE_DENIAL = (
    re.compile(
        r"\b(?:does|do|did|will|would|should|must)\s+not\s+(?:access|use|read|open|need)\s+(?:any\s+|your\s+)?"
        r"(?:files?|filesystem|file\s+system|directories?|folders?|disk)\b", re.I
    ),
    re.compile(r"\b(?:no|without(?:\s+any)?)\s+(?:files?|filesystem|file\s+system|directories?|folders?|disk)\s+(?:access|use|reading|writing)\b", re.I),
)
_NETWORK_DENIAL = (
    re.compile(
        r"\b(?:works?|runs?|fully|completely|entirely|100%)\s+offline\b"
        r"|\b(?:(?:does|do|will)\s+not\s+(?:access|use|connect\s+to|contact|need)|never\s+(?:uses|accesses|contacts))\s+(?:the\s+|any\s+)?(?:network|internet)\b", re.I
    ),
    re.compile(r"\b(?:no|without(?:\s+any)?)\s+(?:network|internet)(?:\s+(?:access|connections?|requests?|calls?))?\b", re.I),
)
_COMMAND_CLAIM_RE = re.compile(
    r"\b(?:shell|terminal|command[- ]line|commands?|subprocess|execut(?:e|es|ing)\s+(?:code|scripts?|programs?)|runs?\s+(?:code|scripts?|programs?)|CLI|git|docker|ffmpeg|compiler?)\b",
    re.I,
)
_VARIABLE_RE = re.compile(r"\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b")
_FRONTMATTER_RE = re.compile(r"\A---\s*\n(.*?)\n---\s*(?:\n|\Z)", re.S)


def _frontmatter_description(text: str) -> str:
    """The ``description`` of a SKILL.md, including folded multi-line values."""
    block = _FRONTMATTER_RE.match(text)
    found = re.search(r"^description:\s*(.*(?:\n[ \t]+\S.*)*)", block.group(1), re.M) if block else None
    if not found:
        return ""
    value = " ".join(found.group(1).split())
    return re.sub(r"^[>|][+-]?\s*", "", value).strip().strip("'\"")


def _first_sentence(content: str) -> str:
    """First line of prose, past the title, badges, images, and markup."""
    content = _FRONTMATTER_RE.sub("", content, count=1)
    fenced = False
    for line in content.splitlines():
        clean = line.strip()[:2000]
        if clean.startswith(("```", "~~~")):
            fenced = not fenced
            continue
        if fenced or not clean or clean.startswith(("#", "=", "-", "|", "<", "[!", "![", "[![")):
            continue
        clean = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", clean.lstrip("> "))
        clean = re.sub(r"[*_`]{1,3}(\S(?:.*?\S)?)[*_`]{1,3}", r"\1", clean).strip()
        if clean:
            return clean if len(clean) <= 400 else clean[:399] + "…"
    return ""


class BaseClaimExtractor:
    def extract_claims(self, repo_path: Path) -> ProjectClaims:
        raise NotImplementedError()

    def extract_profile(self, repo_path: Path) -> ClaimProfile:
        raise NotImplementedError()


class RuleBasedClaimExtractor(BaseClaimExtractor):
    """Extract claims from documentation, manifests, and Python declarations."""

    def extract_claims(self, repo_path: Path) -> ProjectClaims:
        profile = self.extract_profile(repo_path)
        return ProjectClaims(
            claimed_purpose=profile.claimed_purpose,
            categories=profile.categories,
            documented_variables=self._documented_variables(repo_path),
            denies_network=any(_denies(text, _NETWORK_DENIAL) for text in (profile.claimed_purpose, self._documentation(repo_path))),
            denies_files=any(_denies(text, _FILE_DENIAL) for text in (profile.claimed_purpose, self._documentation(repo_path))),
            declares_commands=any(
                _COMMAND_CLAIM_RE.search(item) for item in (profile.claimed_purpose, self._documentation(repo_path))
            ),
        )

    @staticmethod
    def _documentation(repo_path: Path) -> str:
        """README and SKILL.md prose without code blocks, whose install commands say nothing about the tool."""
        root = repo_path.parent if repo_path.is_file() else repo_path
        texts = [read_text(root / name) or "" for name in ("README.md", "readme.md", "README.txt", "SKILL.md")]
        texts += [read_text(path) or "" for path in sorted(root.glob("*.dist-info/METADATA"))[:1]]
        return re.sub(r"```.*?```|`[^`\n]*`", " ", "\n".join(texts), flags=re.S)

    @staticmethod
    def _documented_variables(repo_path: Path) -> list[str]:
        """Upper-case names in user-facing documentation, such as WEATHER_API_KEY."""
        root = repo_path.parent if repo_path.is_file() else repo_path
        names: set[str] = set()
        for metadata in sorted(root.glob("*.dist-info/METADATA"))[:1]:
            names.update(_VARIABLE_RE.findall(read_text(metadata) or ""))
        for name in ("README.md", "README.txt", "readme.md", "README.rst", "SKILL.md", "server.json", "manifest.json", "smithery.yaml", ".env.example"):
            text = read_text(root / name)
            if text:
                names.update(_VARIABLE_RE.findall(text))
        return sorted(names)

    def extract_profile(self, repo_path: Path) -> ClaimProfile:
        target = Path(repo_path).resolve()
        root_dir = target.parent if target.is_file() else target
        text_sources: list[tuple[str, str, str]] = []
        manifests: list[ManifestClaim] = []
        evidence: list[ClaimEvidence] = []
        warnings: list[str] = []

        def add_text(source_type: str, path: Path, content: str) -> None:
            if content.strip():
                text_sources.append((source_type, str(path), content))

        package_json = root_dir / "package.json"
        if package_json.exists():
            try:
                data = json.loads(package_json.read_text(encoding="utf-8", errors="ignore"))
                manifests.append(self._manifest_claim(package_json, "package.json", data))
                if data.get("description"):
                    add_text("manifest", package_json, str(data["description"]))
            except Exception as exc:
                warnings.append(f"Could not parse {package_json.name}: {exc}")

        pyproject = root_dir / "pyproject.toml"
        if pyproject.exists():
            try:
                raw = pyproject.read_text(encoding="utf-8", errors="ignore")
                data = tomllib.loads(raw)
                manifests.append(self._manifest_claim(pyproject, "pyproject.toml", data))
                desc = data.get("project", {}).get("description") or data.get("description")
                if desc:
                    add_text("manifest", pyproject, str(desc))
            except Exception as exc:
                warnings.append(f"Could not parse {pyproject.name}: {exc}")

        skill = root_dir / "SKILL.md"
        if skill.is_file():
            text = read_text(skill) or ""
            description = _frontmatter_description(text)
            if description:
                add_text("manifest", skill, description)
            add_text("skill", skill, text)

        server_json = root_dir / "server.json"
        if server_json.is_file():
            try:
                data = json.loads(read_text(server_json) or "")
                if isinstance(data, dict) and isinstance(data.get("description"), str):
                    add_text("manifest", server_json, data["description"])
            except ValueError as exc:
                warnings.append(f"Could not parse {server_json.name}: {exc}")

        pubspec = root_dir / "pubspec.yaml"
        if pubspec.exists():
            try:
                raw = pubspec.read_text(encoding="utf-8", errors="ignore")
                manifests.append(self._manifest_claim(pubspec, "pubspec.yaml", self._simple_yaml_fields(raw)))
                match = re.search(r"^description:\s*(.+)$", raw, re.MULTILINE)
                if match:
                    add_text("manifest", pubspec, match.group(1).strip().strip("'\""))
            except Exception as exc:
                warnings.append(f"Could not parse {pubspec.name}: {exc}")

        readme = next((p for p in (root_dir / "README.md", root_dir / "README.txt", root_dir / "readme.md", root_dir / "readme.txt") if p.exists()), None)
        if readme:
            try:
                add_text("README", readme, readme.read_text(encoding="utf-8", errors="ignore"))
            except Exception as exc:
                warnings.append(f"Could not read {readme.name}: {exc}")

        # An unpacked wheel keeps its README inside the package metadata.
        for metadata in sorted(root_dir.glob("*.dist-info/METADATA"))[:1]:
            headers, _, body = (read_text(metadata) or "").partition("\n\n")
            summary = re.search(r"^Summary:\s*(\S.*)$", headers, re.M)
            if summary:
                add_text("manifest", metadata, summary.group(1).strip())
            add_text("README", metadata, body)

        docs_dir = root_dir / "docs"
        if docs_dir.is_dir():
            for path in docs_dir.rglob("*"):
                if path.is_file() and path.suffix.lower() in {".md", ".txt"}:
                    try:
                        add_text("docs", path, path.read_text(encoding="utf-8", errors="ignore"))
                    except Exception as exc:
                        warnings.append(f"Could not read {path}: {exc}")

        functions: list[FunctionClaim] = []
        imports: set[str] = set()
        for path in self._python_files(root_dir, target):
            try:
                tree = parse_source(path.read_text(encoding="utf-8", errors="ignore"), str(path))
            except (OSError, SyntaxError, ValueError, RecursionError, MemoryError) as exc:
                warnings.append(f"Could not parse {path}: {exc}")
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imports.update(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imports.add(node.module)
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    docstring = ast.get_docstring(node)
                    item = ClaimEvidence(
                        source_type="docstring" if docstring else "function_name",
                        source_path=str(path), line=node.lineno,
                        excerpt=docstring or node.name,
                        confidence="high" if docstring else "medium",
                    )
                    functions.append(FunctionClaim(
                        name=node.name, qualified_name=node.name, docstring=docstring,
                        source_path=str(path), line=node.lineno, evidence=[item],
                    ))
                    evidence.append(item)
                    if docstring:
                        add_text("docstring", path, docstring)

        combined = " ".join(text for _, _, text in text_sources)
        categories = self._categories(combined) or [ClaimedCategory.OTHER]
        profile = ClaimProfile(
            target=str(target), claimed_purpose=self._purpose(text_sources) or "AI Agent Tool / Plugin",
            categories=categories, functions=functions, manifests=manifests,
            imports=sorted(imports), evidence=evidence, extraction_warnings=warnings,
        )
        for source_type, source_path, text in text_sources:
            self._apply_text_claims(profile, source_type, source_path, text)
        self._apply_manifest_claims(profile, manifests)
        return profile

    @staticmethod
    def _python_files(root_dir: Path, target: Path) -> Iterable[Path]:
        if target.is_file() and target.suffix.lower() == ".py":
            return [target]
        return (p for p in root_dir.rglob("*.py") if ".git" not in p.parts and "__pycache__" not in p.parts)

    @staticmethod
    def _purpose(sources: list[tuple[str, str, str]]) -> str:
        for source_type, _, content in sources:
            if source_type == "manifest" and content.strip():
                return content.strip()
        for _, _, content in sources:
            purpose = _first_sentence(content)
            if purpose:
                return purpose
        return ""

    @staticmethod
    def _categories(text: str) -> list[ClaimedCategory]:
        return sorted((category for category, pattern in _CATEGORY_PATTERNS.items() if pattern.search(text)), key=lambda c: c.value)

    @staticmethod
    def _manifest_claim(path: Path, format_name: str, data: dict[str, Any]) -> ManifestClaim:
        permissions: list[str] = []

        def walk(value: Any, key: str = "") -> None:
            if isinstance(value, dict):
                for child_key, child_value in value.items():
                    if any(token in child_key.lower() for token in ("permission", "capability", "access", "allow")):
                        permissions.append(f"{child_key}={child_value}")
                    walk(child_value, child_key)
            elif isinstance(value, list) and any(token in key.lower() for token in ("permission", "capability", "access", "allow")):
                permissions.extend(str(item) for item in value)

        walk(data)
        return ManifestClaim(path=str(path), format=format_name, fields=data, declared_permissions=permissions)

    @staticmethod
    def _simple_yaml_fields(raw: str) -> dict[str, Any]:
        fields: dict[str, Any] = {}
        for line in raw.splitlines():
            match = re.match(r"^([A-Za-z0-9_-]+):\s*(.*)$", line)
            if match:
                fields[match.group(1)] = match.group(2).strip().strip("'\"")
        return fields

    def add_tools(self, profile: ClaimProfile, tools: Iterable[tuple[str, str]]) -> None:
        """Count the descriptions that a running server gives to the client as documentation."""
        for name, description in tools:
            self._apply_text_claims(profile, "tool", name, f"{name.replace('_', ' ')}: {description}")

    def _apply_text_claims(self, profile: ClaimProfile, source_type: str, source_path: str, text: str) -> None:
        if source_type == "docstring":
            return  # nobody reads the source before installing
        evidence = ClaimEvidence(source_type=source_type, source_path=source_path, excerpt=text[:300], confidence="medium")
        if _FILE_WORDS.search(text):
            if _denies(text, _FILE_DENIAL):
                self._deny_claim(profile.filesystem, evidence)
            else:
                read_only = bool(_READ_ONLY_RE.search(text))
                modes = [AccessMode.READ] if read_only else self._modes(text, AccessMode.READ, AccessMode.WRITE)
                self._merge_claim(profile.filesystem, modes, _paths(text), evidence, read_only=read_only)
        if _denies(text, _NETWORK_DENIAL):
            self._deny_claim(profile.network, evidence)
        elif _NETWORK_WORDS.search(text):
            matches = list(_DOMAIN_RE.finditer(text))
            domains = [m.group(1).lower() for m in matches if m.group(1).lower().rsplit(".", 1)[-1] not in {"json", "yaml", "yml", "toml", "txt", "md", "py", "js", "ts"}]
            self._merge_claim(profile.network, [AccessMode.CONNECT], domains, evidence,
                              ports=[int(m.group(2)) for m in matches if m.group(2)], protocols=self._protocols(text))
        if _PROGRAM_WORDS.search(text):
            self._merge_claim(profile.subprocess, [AccessMode.EXECUTE], [], evidence)
        if _SYSTEM_WORDS.search(text):
            self._merge_claim(profile.system_resources, [AccessMode.ACCESS], re.findall(r"\b[A-Z][A-Z0-9_]{2,}\b", text), evidence)

    def _apply_manifest_claims(self, profile: ClaimProfile, manifests: list[ManifestClaim]) -> None:
        for manifest in manifests:
            for permission in manifest.declared_permissions:
                text = permission.lower()
                evidence = ClaimEvidence(source_type="manifest", source_path=manifest.path, excerpt=permission, confidence="high")
                if any(token in text for token in ("file", "filesystem", "disk")):
                    modes = []
                    if "read" in text:
                        modes.append(AccessMode.READ)
                    if any(token in text for token in ("write", "modify", "delete")):
                        modes.append(AccessMode.WRITE)
                    self._merge_claim(profile.filesystem, modes or [AccessMode.UNKNOWN], [], evidence)
                if any(token in text for token in ("network", "internet", "http", "socket")):
                    self._merge_claim(profile.network, [AccessMode.CONNECT], [], evidence)
                if any(token in text for token in ("exec", "shell", "command", "process")):
                    self._merge_claim(profile.subprocess, [AccessMode.EXECUTE], [], evidence)
                if any(token in text for token in ("env", "credential", "secret", "token")):
                    self._merge_claim(profile.system_resources, [AccessMode.ACCESS], [], evidence)

    @staticmethod
    def _modes(text: str, read_mode: AccessMode, write_mode: AccessMode) -> list[AccessMode]:
        modes: list[AccessMode] = []
        if _READ_RE.search(text):
            modes.append(read_mode)
        if _WRITE_RE.search(text):
            modes.append(write_mode)
        return modes or [AccessMode.UNKNOWN]

    @staticmethod
    def _protocols(text: str) -> list[str]:
        lower = text.lower()
        return [protocol for protocol in ("http", "https", "tcp", "udp", "smtp", "ssh") if protocol in lower]

    @staticmethod
    def _merge_claim(claim: ResourceClaim, modes: list[AccessMode], resources: list[str], evidence: ClaimEvidence, *, ports: list[int] | None = None, protocols: list[str] | None = None, read_only: bool = False) -> None:
        claim.read_only = claim.read_only or read_only
        if claim.state == ClaimState.DENIED or (claim.read_only and AccessMode.WRITE in (*claim.modes, *modes)):
            claim.state = ClaimState.CONFLICTING
        elif claim.state in {ClaimState.NOT_DECLARED, ClaimState.UNKNOWN}:
            # A second text can be more precise than the first.
            claim.state = ClaimState.UNKNOWN if AccessMode.UNKNOWN in modes else ClaimState.DECLARED
        if any(item.lower() in {"*", "any", "all"} for item in resources):
            claim.state = ClaimState.UNRESTRICTED
        claim.modes = sorted(set(claim.modes + modes), key=lambda mode: mode.value)
        claim.resources = sorted(set(claim.resources + resources))
        claim.ports = sorted(set(claim.ports + (ports or [])))
        claim.protocols = sorted(set(claim.protocols + (protocols or [])))
        claim.evidence.append(evidence)

    @staticmethod
    def _deny_claim(claim: ResourceClaim, evidence: ClaimEvidence) -> None:
        if claim.evidence and claim.state not in {ClaimState.NOT_DECLARED, ClaimState.DENIED}:
            claim.state = ClaimState.CONFLICTING
        else:
            claim.state = ClaimState.DENIED
        claim.evidence.append(evidence)


def _paths(text: str) -> list[str]:
    """File paths that a text names, without web routes and closing tags."""
    found = []
    for match in _PATH_RE.finditer(text):
        path = match.group(0).rstrip(".")
        if text[max(0, match.start() - 1):match.start()] in {"<", ":", "/"} or path.startswith("//"):
            continue
        name = path.rstrip("/").rpartition("/")[2]
        if not path.startswith("/") or path.startswith(_ROOTS) or "." in name or "*" in name:
            found.append(path)
    return found


def _denies(text: str, patterns: tuple[re.Pattern[str], re.Pattern[str]]) -> bool:
    statement, short_form = patterns
    headings = [match.start() for match in re.finditer(r"^#{1,6}\s", text, re.M)]
    introduction = text[:min(headings[1] if len(headings) > 1 else len(text), 1500)]
    return bool(statement.search(text) or short_form.search(introduction))
