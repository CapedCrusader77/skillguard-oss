import re
from pathlib import Path

from skillguard.analyzers.base import BaseAnalyzer, register_analyzer
from skillguard.core.credentials import PROVIDER_PATTERNS, is_placeholder, is_secret_name
from skillguard.core.files import iter_files, read_text, relative_path
from skillguard.models.finding import Finding, make_finding
from skillguard.scanners.shell_scanner import RE_DECODE_TO_SHELL, RE_DOWNLOAD_TO_SHELL

_RE_USES = re.compile(r"^(?:-\s*)?uses\s*:\s*[\"']?([^#\s\"']+)")
_RE_SHA = re.compile(r"^[a-fA-F0-9]{40}$")
_RE_RUN = re.compile(r"^(\s*)(-\s+)?run\s*:\s*(.*)$")
_RE_SCRIPT = re.compile(r"^(\s*)(-\s+)?script\s*:\s*(.*)$")
_RE_PLAIN_VALUE = re.compile(r"^(?:-\s*)?([\w\-]+)\s*:\s*[\"']?([^\"'\s${}#][^\"'\s]{10,})[\"']?\s*(?:#.*)?$")
# Event fields that anyone who can open an issue or pull request can write.
_RE_UNTRUSTED = re.compile(
    r"\$\{\{[^}]{0,500}\bgithub\.(?:head_ref\b|event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.(?:ref|label|repo\.\w+))"
    r"|comment\.body|review\.body|review_comment\.body|discussion\.(?:title|body)|pages\b[^}]{0,200}page_name"
    r"|commits\b[^}]{0,200}\.(?:message|author\.\w+)|head_commit\.(?:message|author\.\w+)|workflow_run\.(?:head_branch|head_commit[\w.]*|display_title)))",
    re.I,
)
_RE_PR_CHECKOUT = re.compile(r"github\.(?:event\.pull_request\.head\.(?:sha|ref)|head_ref)|refs/pull/", re.I)


def _is_workflow(path: Path) -> bool:
    if path.suffix.lower() not in {".yml", ".yaml"}:
        return False
    return path.name in {"action.yml", "action.yaml"} or path.parent.as_posix().endswith(".github/workflows")


@register_analyzer
class GithubActionsAnalyzer(BaseAnalyzer):
    """
    Scans GitHub Actions workflows and action definitions for supply chain
    vulnerabilities: remote scripts, unpinned actions, hardcoded secrets,
    script injection, and pull request code running with write access.
    """
    def analyze(self, repo_path: Path) -> list[Finding]:
        findings: list[Finding] = []
        for file_path in iter_files(repo_path, _is_workflow, hidden_dirs={".github"}):
            content = read_text(file_path)
            if content is not None:
                self._scan_workflow(content, relative_path(file_path, repo_path), findings)
        return findings

    def _scan_workflow(self, content: str, rel_path: str, findings: list[Finding]) -> None:
        script_indent: int | None = None
        runs_for_forks = bool(re.search(r"^[ \t]*(?:-[ \t]*)?pull_request_target\b|^on[ \t]*:.*\bpull_request_target\b", content, re.M))

        for number, line in enumerate(content.splitlines(), 1):
            clean = line.strip()
            if not clean or clean.startswith("#"):
                continue
            indent = len(line) - len(line.lstrip())
            if script_indent is not None and indent <= script_indent:
                script_indent = None
            block = _RE_RUN.match(line) or _RE_SCRIPT.match(line)
            if block:
                script_indent = len(block.group(1)) + len(block.group(2) or "")
            in_script = script_indent is not None

            if RE_DOWNLOAD_TO_SHELL.search(clean) or RE_DECODE_TO_SHELL.search(clean):
                findings.append(make_finding("GHA001", rel_path, number, "Remote script execution (curl/wget piped to bash/sh) detected in workflow step"))

            uses = _RE_USES.match(clean)
            if uses:
                self._check_action(uses.group(1), rel_path, number, findings)

            untrusted = _RE_UNTRUSTED.search(clean) if in_script else None
            if untrusted:
                field = re.search(r"github\.[\w.\[\]*]+", untrusted.group(0))
                findings.append(make_finding(
                    "GHA004", rel_path, number,
                    f"Text controlled by outsiders is pasted into a script: {field.group(0) if field else 'event data'}"))

            if runs_for_forks and re.match(r"(?:ref|repository)\s*:", clean) and _RE_PR_CHECKOUT.search(clean):
                findings.append(make_finding("GHA005", rel_path, number, "pull_request_target workflow checks out the pull request's code"))

            if re.match(r"permissions\s*:\s*write-all\b", clean):
                findings.append(make_finding("GHA006", rel_path, number, "The workflow token can write to everything (permissions: write-all)"))

            self._check_secret(clean, rel_path, number, findings)

    @staticmethod
    def _check_action(reference: str, rel_path: str, number: int, findings: list[Finding]) -> None:
        if reference.startswith(("./", "/")):
            return
        if reference.startswith("docker://"):
            if "@sha256:" not in reference:
                findings.append(make_finding("GHA002", rel_path, number, f"Container action not pinned to a digest: '{reference}'"))
            return
        action, _, version = reference.partition("@")
        if not version:
            findings.append(make_finding("GHA002", rel_path, number, f"Action does not specify a version or commit SHA: '{reference}'"))
        elif not _RE_SHA.match(version):
            findings.append(make_finding("GHA002", rel_path, number, f"Action not pinned to immutable commit SHA: '{action}' (current version: '{version}')"))

    @staticmethod
    def _check_secret(line: str, rel_path: str, number: int, findings: list[Finding]) -> None:
        provider = next((name for name, pattern in PROVIDER_PATTERNS.items() if pattern.search(line)), None)
        if provider:
            findings.append(make_finding("GHA003", rel_path, number, f"Hardcoded credential detected in workflow file: {provider}"))
            return
        assignment = _RE_PLAIN_VALUE.match(line)
        if assignment and is_secret_name(assignment.group(1)) and not is_placeholder(assignment.group(2)):
            findings.append(make_finding(
                "GHA003", rel_path, number,
                f"Potential hardcoded token or secret detected in parameter '{assignment.group(1)}'", confidence="MEDIUM"))
