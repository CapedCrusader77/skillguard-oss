import re
from pathlib import Path
from typing import List

from skillguard.analyzers.base import BaseAnalyzer, register_analyzer
from skillguard.core.files import iter_files, read_text, relative_path
from skillguard.models.finding import Finding, make_finding
from skillguard.scanners.shell_scanner import RE_DECODE_TO_SHELL, RE_DOWNLOAD_TO_SHELL, logical_lines

_RE_ADD_URL = re.compile(r"^ADD\s+(?:--\S+\s+)*https?://", re.IGNORECASE)
_RE_CHMOD_777 = re.compile(r"chmod\s+(?:-\w+\s+)*(?:0?777|a\+rwx)\b", re.IGNORECASE)
_RE_PRIVILEGED = re.compile(r"(?<!\S)--(?:privileged|security=insecure)\b", re.IGNORECASE)
_RE_USER = re.compile(r"^USER\s+(\S+)", re.IGNORECASE)
_RE_FROM = re.compile(r"^FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", re.IGNORECASE)


def _is_dockerfile(path: Path) -> bool:
    name = path.name.lower()
    return name in {"dockerfile", "containerfile"} or name.startswith("dockerfile.") or name.endswith(".dockerfile")


@register_analyzer
class DockerfileAnalyzer(BaseAnalyzer):
    """
    Scans Dockerfiles for dangerous patterns, root execution, and remote scripts executions.
    """
    def analyze(self, repo_path: Path) -> List[Finding]:
        findings: List[Finding] = []
        for file_path in iter_files(repo_path, _is_dockerfile):
            content = read_text(file_path)
            if content is not None:
                self._scan_dockerfile(content, relative_path(file_path, repo_path), findings)
        return findings

    def _scan_dockerfile(self, content: str, rel_path: str, findings: List[Finding]) -> None:
        # Only the last stage decides which user the shipped container runs as.
        user, user_line, stage_line = None, 0, 1
        stages: set[str] = set()

        for number, line in logical_lines(content):
            if not line or line.startswith("#"):
                continue

            base = _RE_FROM.match(line)
            if base:
                image, alias = base.group(1), base.group(2)
                user, user_line, stage_line = None, 0, number
                if image.lower() not in stages:
                    self._check_base_image(image, rel_path, number, findings)
                if alias:
                    stages.add(alias.lower())
                continue

            user_match = _RE_USER.match(line)
            if user_match:
                user, user_line = user_match.group(1).strip().lower(), number

            if line.upper().startswith("RUN") and (RE_DOWNLOAD_TO_SHELL.search(line) or RE_DECODE_TO_SHELL.search(line)):
                findings.append(make_finding("DKR003", rel_path, number, "Remote script execution during build (curl/wget piped to bash/sh) detected"))
            if _RE_ADD_URL.match(line) and "--checksum" not in line.lower():
                findings.append(make_finding("DKR004", rel_path, number, "ADD instruction used with an unverified remote URL"))
            if _RE_CHMOD_777.search(line):
                findings.append(make_finding("DKR005", rel_path, number, "Overly permissive file permissions (chmod 777) detected"))
            if _RE_PRIVILEGED.search(line):
                findings.append(make_finding("DKR006", rel_path, number, "Privileged container flag or run parameter detected"))

        if user is None:
            findings.append(make_finding("DKR002", rel_path, stage_line, "No USER instruction found; container runs as root by default"))
        elif user.split(":")[0] in {"root", "0"}:
            findings.append(make_finding("DKR001", rel_path, user_line, "Container configured to run as root user"))

    @staticmethod
    def _check_base_image(image: str, rel_path: str, number: int, findings: List[Finding]) -> None:
        if image.lower() == "scratch" or "@sha256:" in image or "$" in image:
            return
        name = image.rpartition("/")[2]
        tag = name.partition(":")[2]
        if tag in {"", "latest"}:
            findings.append(make_finding("DKR007", rel_path, number, f"Base image '{image}' has no fixed version"))
