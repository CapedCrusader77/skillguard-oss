from pathlib import Path
from typing import List

from skillguard.analyzers.base import BaseAnalyzer, register_analyzer
from skillguard.core.credentials import (
    ASSIGNMENT_PATTERN,
    BEARER_PATTERN,
    ENV_LINE_PATTERN,
    PRIVATE_KEY_PATTERN,
    PROVIDER_PATTERNS,
    is_placeholder,
    is_placeholder_token,
    is_secret_name,
    is_wordlike,
    looks_like_reference,
)
from skillguard.core.files import iter_files, read_text, relative_path
from skillguard.models.finding import Finding, make_finding

SCAN_EXTENSIONS = {
    ".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".dart",
    ".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".properties", ".xml",
    ".env", ".txt", ".md", ".sh", ".bash", ".zsh", ".ipynb", ".pem", ".key",
}
SCAN_NAMES = {".npmrc", ".pypirc", ".netrc", ".git-credentials", "credentials"}
_LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock"}
_DOC_EXTENSIONS = {".md", ".txt"}


def _is_example_context(rel_path: str) -> bool:
    """Documentation, tests, and templates, where made-up values are normal."""
    parts = rel_path.lower().split("/")
    name = parts[-1]
    return (
        Path(name).suffix in _DOC_EXTENSIONS
        or name.endswith((".example", ".sample", ".template", ".dist"))
        or name.startswith("test_") or "_test." in name or ".test." in name or ".spec." in name
        or any(part in {"test", "tests", "__tests__", "fixtures", "examples", "example", "docs"} for part in parts[:-1])
    )


@register_analyzer
class SecretAnalyzer(BaseAnalyzer):
    """
    Scans source files, config files, and environment files for hardcoded secrets,
    API keys, and password credentials.
    """
    def analyze(self, repo_path: Path) -> List[Finding]:
        findings: List[Finding] = []

        def wanted(path: Path) -> bool:
            return path.name not in _LOCKFILES and not path.name.endswith((".d.ts", ".d.mts", ".d.cts")) and (
                path.suffix.lower() in SCAN_EXTENSIONS or path.name in SCAN_NAMES or path.name.startswith(".env")
            )

        for file_path in iter_files(repo_path, wanted):
            content = read_text(file_path)
            if content is not None:
                self._scan_content(content, file_path, relative_path(file_path, repo_path), findings)
        return findings

    def _scan_content(self, content: str, file_path: Path, rel_path: str, findings: List[Finding]) -> None:
        is_env = file_path.name.startswith(".env") or file_path.suffix.lower() in {".env", ".properties", ".ini"}
        examples = _is_example_context(rel_path)
        for match in PRIVATE_KEY_PATTERN.finditer(content):
            line = content.count("\n", 0, match.start()) + 1
            findings.append(make_finding("SEC101", rel_path, line, "Hardcoded credential detected: private key"))
        for number, line in enumerate(content.splitlines(), 1):
            clean = line.strip()
            if not clean:
                continue

            provider = next((name for name, pattern in PROVIDER_PATTERNS.items()
                             if (match := pattern.search(clean)) and not is_placeholder_token(match.group(0), example_context=examples)), None)
            if provider == "JSON Web Token" and examples:
                provider = None
            if provider:
                # Google issues this format for browser keys that are public by
                # design (Maps, Firebase), so it does not prove a leak.
                public = provider == "Google API key" and not is_env
                findings.append(make_finding(
                    "SEC101", rel_path, number, f"Hardcoded credential detected: {provider}",
                    **({"severity": "HIGH", "confidence": "MEDIUM"} if public else {}),
                ))
                continue

            bearer = BEARER_PATTERN.search(clean)
            if bearer and not examples and not is_placeholder(bearer.group(1)):
                findings.append(make_finding("SEC101", rel_path, number, "Hardcoded credential detected: bearer token", confidence="MEDIUM"))
                continue

            # A commented-out assignment is usually documentation; a commented
            # provider token above is still a leaked token.
            # Minified lines are skipped here: they hold thousands of unrelated
            # short assignments.
            if clean.startswith(("#", "//")) or len(clean) > 5000:
                continue
            name, value = self._secret_assignment(clean, is_env)
            if name:
                # In source code a value made of plain words is usually an
                # option or a documentation sample; in an .env file it is not.
                doubtful = examples or (is_wordlike(value) and not is_env)
                # Some services issue keys that are meant to be public, and only
                # a provider's own format proves otherwise.
                severity = "MEDIUM" if doubtful else None if is_env else "HIGH"
                findings.append(make_finding(
                    "SEC101", rel_path, number,
                    f"Hardcoded credential detected: Potential secret assignment in '{name}'",
                    confidence="LOW" if doubtful else "MEDIUM",
                    severity=severity,
                ))

    @staticmethod
    def _secret_assignment(line: str, is_env: bool) -> tuple[str, str]:
        matches = list(ASSIGNMENT_PATTERN.finditer(line))
        if is_env and (env_match := ENV_LINE_PATTERN.match(line)):
            matches.append(env_match)
        for match in matches:
            value = match["value"]
            if is_secret_name(match["name"]) and not is_placeholder(value) and not looks_like_reference(value):
                return match["name"], value
        return "", ""
