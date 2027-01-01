import re
from pathlib import Path

from skillguard.analyzers.base import BaseAnalyzer, register_analyzer
from skillguard.core.files import iter_files, read_text, relative_path
from skillguard.core.repository_discovery import SUPPORTED_EXTENSIONS
from skillguard.models.finding import Finding, make_finding
from skillguard.scanners.javascript_scanner import strip_comments
from skillguard.scanners.pattern_scanner import LANGUAGES, blank_comments

SUPPORTED_CODE_EXTENSIONS = set(SUPPORTED_EXTENSIONS)

# Services whose main use in third-party code is receiving data quietly: request
# bins, tunnels, out-of-band testing hosts, and anonymous paste or file drops.
COLLECTION_HOSTS = (
    "webhook.site", "requestbin.com", "requestbin.net", "pipedream.net", "hookbin.com", "beeceptor.com", "requestcatcher.com",
    "ngrok.io", "ngrok.app", "ngrok-free.app", "ngrok-free.dev", "trycloudflare.com", "serveo.net", "localtunnel.me", "loca.lt",
    "burpcollaborator.net", "oastify.com", "interact.sh", "interactsh.com", "oast.fun", "oast.live", "oast.site", "oast.online", "oast.pro", "oast.me",
    "dnslog.cn", "ceye.io", "canarytokens.com",
    "pastebin.com", "hastebin.com", "paste.ee", "rentry.co", "transfer.sh", "file.io", "0x0.st", "termbin.com", "anonfiles.com", "bashupload.com",
)
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "[::1]", "example.com", "example.org", "example.net"}
_RE_URL = re.compile(r"\b(?:https?|wss?|ftp)://(?:[^/\s'\"@]+@)?([^/\s'\"`)>\]},#?\\:]+)", re.IGNORECASE)
_RE_BARE_COLLECTION_HOST = re.compile(r"(?<=[\"'`/@.])(?<!\w\.)((?:[\w-]+\.)*(?:" + "|".join(re.escape(host) for host in COLLECTION_HOSTS) + r"))(?![\w-]|\.\w)", re.IGNORECASE)
_NETWORK_KEYWORDS = ("requests", "fetch", "axios", "httpx", "urllib", "socket", "http", "ws", "ftp")


def _without_comments(content: str, suffix: str) -> str:
    """The code alone. A line that begins with a comment can go on with code."""
    language = SUPPORTED_EXTENSIONS.get(suffix)
    if language in {"JavaScript", "TypeScript"}:
        return strip_comments(content)
    if language in LANGUAGES:
        return blank_comments(content, LANGUAGES[language])
    return "\n".join("" if line.lstrip().startswith("#") else line for line in content.splitlines())


def is_collection_host(host: str) -> bool:
    host = host.lower().rstrip(".")
    return any(host == known or host.endswith("." + known) for known in COLLECTION_HOSTS)


@register_analyzer
class NetworkDestinationAnalyzer(BaseAnalyzer):
    """
    Scans source files to extract external network destinations
    (domains, IPs, and URLs) referenced in network requests or configuration.
    """
    def analyze(self, repo_path: Path) -> list[Finding]:
        findings: list[Finding] = []
        for file_path in iter_files(repo_path, lambda path: path.suffix.lower() in SUPPORTED_CODE_EXTENSIONS):
            content = read_text(file_path)
            if content is not None:
                self._scan_content(_without_comments(content, file_path.suffix.lower()), relative_path(file_path, repo_path), findings)
        return findings

    def _scan_content(self, content: str, rel_path: str, findings: list[Finding]) -> None:
        seen: set[str] = set()
        for number, line in enumerate(content.splitlines(), 1):
            clean = line.strip()
            if not clean:
                continue
            hosts = [host.lower() for host in _RE_URL.findall(clean)]
            hosts += [host.lower() for host in _RE_BARE_COLLECTION_HOST.findall(clean)]
            for host in hosts:
                if host in seen or host in _LOCAL_HOSTS or "." not in host or host.endswith((".example", ".example.com", ".test", ".invalid", ".local")):
                    continue
                if any(character in host for character in "${}<%*"):
                    continue
                if is_collection_host(host):
                    seen.add(host)
                    findings.append(make_finding("NET204", rel_path, number, f"Data collection endpoint referenced: {host}"))
                elif any(keyword in clean.lower() for keyword in _NETWORK_KEYWORDS):
                    seen.add(host)
                    findings.append(make_finding("NET201", rel_path, number, f"External Destination: {host}", confidence="MEDIUM"))
