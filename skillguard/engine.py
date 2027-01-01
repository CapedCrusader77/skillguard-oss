"""The scan pipeline, independent of how it is started or displayed.

``skillguard scan``, ``skillguard benchmark``, and the local dashboard all call
:func:`scan`, so a repository gets the same result whichever way it is scanned.
"""

from __future__ import annotations

import fnmatch
import os
import time
from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path

from skillguard import __version__
from skillguard.analysis import (
    BehaviorAnalyzer,
    BehaviorProfile,
    ProjectProfiler,
    RuleBasedClaimExtractor,
    RuntimeCapture,
    TrustEvaluator,
)
from skillguard.analysis import verify_runtime as compare_runtime_claims
from skillguard.analysis.models import EvaluationReport
from skillguard.analysis.runtime_verification import RuntimeVerificationReport
from skillguard.analyzers import analyzer_registry
from skillguard.analyzers.agent_instruction_analyzer import AGENT_DIRS, is_instruction_file
from skillguard.analyzers.mcp_config_analyzer import CONFIG_NAMES
from skillguard.core.credentials import redact, reveal_invisible
from skillguard.core.files import is_inside, iter_files, read_text, relative_path
from skillguard.core.repository_discovery import (
    IGNORE_DIRS,
    PROJECT_MARKERS,
    SUPPORTED_EXTENSIONS,
    discover_files,
    discover_language,
    group_files_by_repository,
    is_project_root,
    visible_directories,
)
from skillguard.core.rules import rules_for, severity_rank
from skillguard.core.scoring import evaluate_risk
from skillguard.core.test_code import CAPABILITY_RULES, is_test_file, tests_are_used
from skillguard.core.trust_score import TrustScoreReport, calculate_trust_score
from skillguard.core.unread import unread_files
from skillguard.core.verdict import VERDICTS, portfolio_verdict, repository_verdict, score_for_verdict
from skillguard.models.finding import Finding, make_finding
from skillguard.models.report import (
    ExecutiveSummary,
    PackageInfo,
    PermissionFootprint,
    PermissionLevel,
    PortfolioSummary,
    Report,
    RepositoryReport,
    RuleInfo,
    ScanCoverage,
    ScanMetadata,
    SkippedDirectory,
)
from skillguard.models.risk import get_risk_level
from skillguard.scanners import scan_source_file

REPORTED_SEVERITIES = {"HIGH", "CRITICAL"}
_SNIPPET_LIMIT = 220

# Dependency trees hold other people's published code, not this repository's.
# They are expected to be skipped, so they are not worth a coverage warning.
_EXPECTED_SKIPS = {"node_modules", ".git", "__pycache__", ".venv", "venv", ".dart_tool", ".next"}


class ScanError(Exception):
    """A scan could not be completed; the message is meant for the user."""


@dataclass(frozen=True)
class ScanOptions:
    full: bool = False
    trust: bool = False
    ai: bool = False
    verify_runtime: bool = False
    runtime_timeout: float = 10.0
    disabled_rules: frozenset[str] = frozenset()
    exclude: tuple[str, ...] = ()
    baseline: frozenset[str] = frozenset()

    @property
    def runs_supply_chain(self) -> bool:
        return self.full or self.verify_runtime

    @property
    def evaluates_claims(self) -> bool:
        return self.trust or self.runs_supply_chain or self.ai


@dataclass
class RepositoryTarget:
    root: Path
    files: list[Path]
    name: str
    display_path: str
    relative_root: str = ""


@dataclass
class Discovery:
    targets: list[RepositoryTarget]
    languages: dict[str, int]
    total_files: int


@dataclass
class ScanEvents:
    """Progress hooks. The defaults do nothing, for use as a library."""

    repository_started: Callable[[str, int, int], None] = lambda name, index, total: None
    warning: Callable[[str], None] = lambda message: None


# --------------------------------------------------------------------- discovery


def discover(scan_path: Path, *, name: str | None = None, display_path: str | None = None, exclude: Iterable[str] = ()) -> Discovery:
    """Find the repositories below ``scan_path`` and the source files of each."""
    patterns = tuple(exclude)
    root = scan_path.resolve()
    if not root.exists():
        raise ScanError(f"Path does not exist: {scan_path}")

    files, git_repos, flutter_roots = discover_files(root)
    base = root.parent if root.is_file() else root
    files = [path for path in files if not is_excluded(relative_path(path, base), patterns)]
    groups = group_files_by_repository(root, files, git_repos, flutter_roots)
    if not groups and root.is_dir() and has_analyzable_manifest(root):
        # A skill can consist of nothing but a SKILL.md, and still be hostile.
        groups = {root: []}
    if root.is_dir() and groups:
        # The same is true of a folder next to ones that do have code.
        for folder in _folders_without_code(root, set(groups), patterns):
            groups.setdefault(folder, [])

    languages = dict.fromkeys(dict.fromkeys(SUPPORTED_EXTENSIONS.values()), 0)
    for path in files:
        languages[discover_language(path) or ""] = languages.get(discover_language(path) or "", 0) + 1

    targets = []
    for repo_root, repo_files in groups.items():
        is_scan_root = repo_root == root
        shown = display_path if display_path and is_scan_root else repo_root.resolve().as_posix()
        targets.append(RepositoryTarget(
            root=root if root.is_file() else repo_root,
            files=sorted(repo_files),
            name=name if name and is_scan_root else (repo_root.name or repo_root.resolve().name or "root"),
            display_path=shown,
            relative_root="" if is_scan_root or root.is_file() else relative_path(repo_root, root),
        ))
    return Discovery(targets=targets, languages=languages, total_files=len(files))


def _folders_without_code(root: Path, covered: set[Path], patterns: tuple[str, ...]) -> list[Path]:
    """Projects among the files an agent reads that no target covers yet."""
    if root in covered:
        return []

    def read_by_an_agent(path: Path) -> bool:
        if covered & set(path.parents) or is_excluded(relative_path(path, root), patterns):
            return False
        return path.name in PROJECT_MARKERS or path.name in CONFIG_NAMES or is_instruction_file(path, root, set())

    found = {}
    for path in iter_files(root, read_by_an_agent, hidden_dirs=AGENT_DIRS):
        found[path.parent if is_project_root(path.parent) else root] = True
    return list(found)


def has_analyzable_manifest(root: Path) -> bool:
    return any(analyzer.has_targets(root) for analyzer in analyzer_registry)


def is_excluded(path: str, patterns: Iterable[str]) -> bool:
    """Match a relative path against globs; ``docs`` also covers ``docs/**``."""
    for pattern in patterns:
        cleaned = pattern.strip().removeprefix("./").rstrip("/")
        if cleaned and (fnmatch.fnmatch(path, cleaned) or path == cleaned or path.startswith(cleaned + "/")):
            return True
    return False


def skipped_directories(root: Path) -> list[SkippedDirectory]:
    """Ignored directories that contain source code, such as ``dist/``."""
    if root.is_file():
        return []
    skipped = []
    for directory, subdirectories, names in os.walk(root):
        found = set(subdirectories) & IGNORE_DIRS
        subdirectories[:] = visible_directories(Path(directory), subdirectories, names)
        for name in sorted(found - set(subdirectories) - _EXPECTED_SKIPS):
            path = Path(directory) / name
            count = sum(1 for _, _, inner in os.walk(path) for item in inner if Path(item).suffix.lower() in SUPPORTED_EXTENSIONS)
            if count:
                skipped.append(SkippedDirectory(path=relative_path(path, root), source_files=count))
    return skipped


# ----------------------------------------------------------------------- findings


def collect_findings(target: RepositoryTarget, options: ScanOptions, nested_roots: list[Path], events: ScanEvents) -> tuple[list[Finding], ScanCoverage]:
    """Run every scanner and analyzer that applies to one repository."""
    root = target.root
    base = root.parent if root.is_file() else root
    findings: list[Finding] = []
    failed: list[str] = []

    for path in target.files:
        try:
            findings.extend(scan_source_file(path, base))
        except Exception as error:  # one bad file must not end the scan
            failed.append(f"{relative_path(path, root)}: {type(error).__name__}")
            events.warning(f"Error scanning {path.name} in {target.name}: {error}")

    for analyzer in analyzer_registry:
        if not (options.runs_supply_chain or analyzer.always_run):
            continue
        try:
            findings.extend(analyzer.analyze(root))
        except Exception as error:
            failed.append(f"{analyzer.__class__.__name__}: {type(error).__name__}")
            events.warning(f"Error running {analyzer.__class__.__name__} on {target.name}: {error}")

    findings.extend(unread_files(root))

    # Analyzers walk the whole tree, so a repository nested inside this one
    # would otherwise be counted twice.
    if nested_roots:
        findings = [f for f in findings if not any(repo in (base / f.file).parents for repo in nested_roots)]
    findings = [f for f in findings if not is_excluded(f.file, options.exclude) and f.id not in options.disabled_rules]
    _set_tests_apart(findings, base, target.files)
    _add_context(findings, base, target.relative_root)

    coverage = ScanCoverage(
        files_scanned=len(target.files),
        full_analysis=options.runs_supply_chain,
        skipped_directories=skipped_directories(root),
        failed_checks=failed,
    )
    return findings, coverage


def _set_tests_apart(findings: list[Finding], base: Path, files: list[Path]) -> None:
    """Lower what only the project's tests do, unless other code loads them."""
    in_tests = [finding for finding in findings if is_test_file(finding.file) and CAPABILITY_RULES.match(finding.id)]
    if not in_tests or tests_are_used(base, files):
        return
    for finding in in_tests:
        finding.in_tests = True
        if finding.severity == "HIGH":
            finding.severity, finding.message = "MEDIUM", f"{finding.message} (in the project's tests)"


def _add_context(findings: list[Finding], base: Path, scope: str) -> None:
    """Attach the source line and a stable fingerprint to each finding."""
    cache: dict[str, list[str]] = {}
    seen: dict[str, int] = defaultdict(int)
    findings.sort(key=lambda f: (f.file, f.line, severity_rank(f.severity), f.id))
    for finding in findings:
        if finding.file not in cache:
            path = base / finding.file
            content = read_text(path) if is_inside(path, base) else None
            cache[finding.file] = content.splitlines() if content else []
        lines = cache[finding.file]
        # Redact messages as well: some quote the matched text.
        finding.message = reveal_invisible(redact(finding.message))
        if finding.snippet is None and 0 < finding.line <= len(lines):
            # Redacting a whole minified file for each finding is very slow.
            snippet = reveal_invisible(redact(lines[finding.line - 1].strip()[:_SNIPPET_LIMIT * 4]))
            finding.snippet = snippet if len(snippet) <= _SNIPPET_LIMIT else snippet[:_SNIPPET_LIMIT - 1] + "…"
        identity = finding.compute_fingerprint(scope=scope)
        finding.fingerprint = finding.compute_fingerprint(seen[identity], scope=scope)
        seen[identity] += 1


def merge_observations(findings: Iterable[Finding], scope: str = "") -> list[Finding]:
    """One entry per rule and file, so a hundred open() calls stay readable."""
    merged: dict[tuple[str, str, str], Finding] = {}
    for finding in findings:
        # Messages of these rules name a specific host or package.
        detail = finding.message if finding.id in {"NET201", "DEP001", "DEP003", "GHA002"} else ""
        key = (finding.id, finding.file, detail)
        if key in merged:
            merged[key].occurrences += 1
        else:
            merged[key] = finding.model_copy(update={"fingerprint": finding.compute_fingerprint(scope=scope, code=f"merged {detail}")})
    return sorted(merged.values(), key=lambda f: (severity_rank(f.severity), f.id, f.file, f.line))


def aggregate_findings(findings: list[Finding]) -> list[Finding]:
    """
    Aggregate duplicate findings in the same file and ID:
    e.g. 14 fetch calls in the same file become a single finding with (14 occurrences) message.
    """
    grouped: dict[tuple[str, str], list[Finding]] = {}
    for finding in findings:
        grouped.setdefault((finding.id, finding.file), []).append(finding)

    aggregated = []
    for group in grouped.values():
        first = group[0]
        confidences = {finding.confidence for finding in group}
        aggregated.append(first.model_copy(update={
            "message": f"{first.message} ({len(group)} occurrences)" if len(group) > 1 else first.message,
            "confidence": next((level for level in ("HIGH", "MEDIUM") if level in confidences), "LOW"),
            "occurrences": len(group),
        }))
    return aggregated


# ---------------------------------------------------------------------- footprint


def permission_footprint(findings: list[Finding], behavior: BehaviorProfile | None) -> PermissionFootprint:
    """Summarize what the code is able to do, by capability."""
    high, medium, none = PermissionLevel.HIGH, PermissionLevel.MEDIUM, PermissionLevel.NONE
    behavior = behavior or BehaviorProfile()

    def ids(category: str) -> set[str]:
        return {finding.id for finding in findings if finding.category == category}

    def level(active: bool, serious: bool) -> PermissionLevel:
        return none if not active else high if serious else medium

    network, files, secrets = ids("NETWORK"), ids("FILE_SYSTEM") | ids("PERSISTENCE"), ids("SECRET_ACCESS") - {"SEC101"}
    all_ids = {finding.id for finding in findings}
    docker = {rule_id for rule_id in all_ids if rule_id.startswith("DKR")}
    workflows = {rule_id for rule_id in all_ids if rule_id.startswith("GHA")}
    sends_data = {"NET001", "NET003", "NET004", "NET005", "NET007", "NET008", "NET102", "NET202", "NET203", "NET204"}

    return PermissionFootprint(
        network_access=level(behavior.network_access, bool(network & sends_data)),
        filesystem_access=level(behavior.filesystem_access, bool(files & {"FIL003", "FIL005", "FIL006", "FIL102", "FIL104", "FIL301", "TNT003", "PER001", "PER002"} or "DKR005" in all_ids)),
        environment_access=level(behavior.credential_access or bool(secrets), behavior.credential_access),
        database_access=high if behavior.database_access else none,
        browser_automation=high if behavior.browser_automation else none,
        command_execution=high if ids("COMMAND_EXECUTION") or ids("CODE_EXECUTION") & {"EXE001", "EXE004"} else none,
        container_management=level(bool(docker), bool(docker & {"DKR003", "DKR005", "DKR006"})),
        git_operations=level(bool(workflows), bool(workflows & {"GHA001", "GHA003", "GHA004", "GHA005"})),
    )


# --------------------------------------------------------------------- repository


def scan_repository(
    target: RepositoryTarget,
    options: ScanOptions,
    nested_roots: list[Path],
    events: ScanEvents,
    *,
    package: PackageInfo | None = None,
) -> RepositoryReport:
    root = target.root
    findings, coverage = collect_findings(target, options, nested_roots, events)
    if package:
        extra = [f for f in package_findings(package, "package.json" if package.registry == "npm" else "METADATA") if f.id not in options.disabled_rules]
        for finding in extra:
            finding.fingerprint = finding.compute_fingerprint(code=finding.id)
        findings = extra + findings

    found = len(findings)
    findings = [f for f in findings if f.fingerprint not in options.baseline]
    suppressed = found - len(findings)

    used = [finding for finding in findings if not finding.in_tests]
    apart = {finding.file for finding in findings if finding.in_tests}
    base = root.parent if root.is_file() else root
    try:
        behavior = BehaviorAnalyzer().analyze_behavior(root, used, files=[path for path in target.files if relative_path(path, base) not in apart])
    except Exception as error:
        behavior = None
        coverage.failed_checks.append(f"BehaviorAnalyzer: {type(error).__name__}")

    score, risk = evaluate_risk(findings, root)
    trust = calculate_trust_score(used, root, behavior=behavior, full_analysis=options.runs_supply_chain)
    reported = [f for f in findings if f.severity.upper() in REPORTED_SEVERITIES]
    merged = merge_observations((f for f in findings if f.severity.upper() not in REPORTED_SEVERITIES), target.relative_root)
    observations = [f for f in merged if f.fingerprint not in options.baseline]
    suppressed += len(merged) - len(observations)
    evaluation = _evaluate_claims(target, options, behavior, events) if options.evaluates_claims else None
    verification = _verify_runtime(target, options, events) if options.verify_runtime else None

    # The claims score starts at 95, so without a mismatch it says nothing.
    lowest = min([
        trust.overall_score,
        *([evaluation.trust_score] if evaluation and (evaluation.mismatches or evaluation.ai_trust_impact) else []),
        *([verification.verification_score] if verification and verification.verification_score is not None else []),
    ])
    unread = sum(1 for f in findings if f.id == "COV001")
    verdict = repository_verdict(
        lowest,
        risk,
        reported,
        ai_verdict=evaluation.ai_verdict if options.ai and evaluation else None,
        verification_incomplete=options.verify_runtime and not (verification and verification.verification_available),
        coverage_incomplete=bool(unread or coverage.failed_checks),
    )
    trust.overall_score = score_for_verdict(lowest, verdict)
    return RepositoryReport(
        name=target.name,
        path=target.display_path,
        relative_root=target.relative_root,
        score=score,
        risk=risk,
        trust_score=trust,
        permission_footprint=permission_footprint(used, behavior),
        findings=sorted(reported, key=lambda f: (severity_rank(f.severity), f.file, f.line)),
        observations=observations,
        suppressed=suppressed,
        coverage=coverage,
        evaluation_report=evaluation,
        runtime_verification=verification,
        project_type=ProjectProfiler().profile_project(root).value,
        verdict=verdict,
        verdict_reasons=_verdict_reasons(verdict, reported, evaluation, verification, unread, coverage),
    )


def report_for_findings(name: str, path: str, findings: list[Finding], base: Path, behavior: BehaviorProfile, project_type: str) -> RepositoryReport:
    """Judge findings that do not come from scanning a project folder."""
    _add_context(findings, base, name)
    score, risk = evaluate_risk(findings)
    trust = calculate_trust_score(findings, behavior=behavior)
    # The explanations of a project's score do not apply to a settings file.
    trust.reasons, trust.top_risks, trust.most_common_behaviors = [], [], []
    reported = [f for f in findings if f.severity.upper() in REPORTED_SEVERITIES]
    unread = sum(1 for f in findings if f.id == "COV001")
    verdict = repository_verdict(trust.overall_score, risk, reported, coverage_incomplete=bool(unread))
    trust.overall_score = score_for_verdict(trust.overall_score, verdict)
    coverage = ScanCoverage(files_scanned=1, full_analysis=True)
    return RepositoryReport(
        name=name,
        path=path,
        relative_root=name,
        score=score,
        risk=risk,
        trust_score=trust,
        permission_footprint=PermissionFootprint(),
        findings=sorted(reported, key=lambda f: (severity_rank(f.severity), f.line)),
        observations=merge_observations((f for f in findings if f.severity.upper() not in REPORTED_SEVERITIES), name),
        coverage=coverage,
        project_type=project_type,
        verdict=verdict,
        verdict_reasons=_verdict_reasons(verdict, reported, None, None, unread, coverage),
    )


def _verdict_reasons(
    verdict: str,
    reported: list[Finding],
    evaluation: EvaluationReport | None,
    verification: RuntimeVerificationReport | None,
    unread: int,
    coverage: ScanCoverage,
) -> list[str]:
    """Plain sentences that explain a verdict other than SAFE."""
    if verdict == "SAFE":
        return []

    def count(number: int, noun: str) -> str:
        return f"{number} {noun}{'' if number == 1 else 's'}"

    reasons = []
    for severity in ("CRITICAL", "HIGH"):
        number = sum(1 for f in reported if f.severity.upper() == severity)
        if number:
            reasons.append(count(number, f"{severity.lower()} finding"))
    if evaluation and evaluation.mismatches:
        names = ", ".join(evaluation.undocumented_variables[:3])
        listed = ", ".join(
            item.removeprefix("Undeclared ") + (f" ({names})" if names and "credential" in item else "") for item in evaluation.mismatches
        )
        reasons.append(f"The description does not mention: {listed}")
    if evaluation and evaluation.ai_verdict and evaluation.ai_verdict != "SAFE":
        reasons.append(f"The AI review says: {evaluation.ai_verdict.lower()}")
    if verification and verification.verification_available and verification.findings:
        severe = [item.message for item in verification.findings if item.severity.upper() == "CRITICAL"]
        rest = len(verification.findings) - len(severe[:3])
        reasons += [f"In the sandbox: {message}" for message in severe[:3]]
        if rest:
            reasons.append(f"Running it showed {count(rest, 'other action' if severe else 'action')} beyond its description")
    elif verification and not verification.verification_available:
        reasons.append(f"The runtime check did not complete: {verification.runtime_profile.error or verification.runtime_profile.status}")
    if unread:
        reasons.append(f"{count(unread, 'file')} could not be analyzed")
    if coverage.failed_checks:
        reasons.append(f"{count(len(coverage.failed_checks), 'check')} stopped with an error")
    return reasons


def _evaluate_claims(target: RepositoryTarget, options: ScanOptions, behavior: BehaviorProfile | None, events: ScanEvents) -> EvaluationReport | None:
    try:
        claims = RuleBasedClaimExtractor().extract_claims(target.root)
        evaluation = TrustEvaluator().evaluate(claims, behavior or BehaviorProfile())
    except Exception as error:
        events.warning(f"Error during claim/behavior evaluation on {target.name}: {error}")
        return None
    if options.ai:
        _apply_ai_assessment(evaluation, behavior or BehaviorProfile(), target.name)
    return evaluation


def _apply_ai_assessment(evaluation: EvaluationReport, behavior: BehaviorProfile, name: str) -> None:
    from skillguard.analysis.llm_providers import get_provider

    capabilities = {
        "Network Access": behavior.network_access,
        "Filesystem Access": behavior.filesystem_access,
        "Database Access": behavior.database_access,
        "Email Access": behavior.email_access,
        "Browser Automation": behavior.browser_automation,
        "Credential Access": behavior.credential_access,
        "Command Execution": behavior.command_execution,
        "Environment Access": behavior.environment_access,
    }
    try:
        result = get_provider().analyze(evaluation.claimed_purpose, capabilities)
    except Exception as error:
        # The user asked for this opinion; a report without it would mislead.
        raise ScanError(f"AI Analysis Error on {name}: {error}") from error
    evaluation.ai_assessment = result.get("assessment", [])
    evaluation.ai_trust_impact = result.get("trust_impact", 0)
    evaluation.ai_verdict = result.get("verdict", "REVIEW REQUIRED")
    evaluation.trust_score = max(0, evaluation.trust_score - abs(evaluation.ai_trust_impact or 0))


def _verify_runtime(target: RepositoryTarget, options: ScanOptions, events: ScanEvents) -> RuntimeVerificationReport | None:
    try:
        claims = RuleBasedClaimExtractor().extract_profile(target.root)
        profile = RuntimeCapture(timeout_seconds=options.runtime_timeout).capture(target.root)
        return compare_runtime_claims(claims, profile)
    except Exception as error:
        events.warning(f"Runtime verification error on {target.name}: {error}")
        return None


# ---------------------------------------------------------------------- portfolio


def _average(values: list[int], default: int = 100) -> int:
    return int(sum(values) / len(values)) if values else default


def _unique(items: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(items))


def max_level(levels: Iterable[PermissionLevel]) -> PermissionLevel:
    """Returns the maximum permission level from a list."""
    present = set(levels)
    return next((lvl for lvl in (PermissionLevel.HIGH, PermissionLevel.MEDIUM, PermissionLevel.LOW) if lvl in present), PermissionLevel.NONE)


def build_report(repositories: list[RepositoryReport], total_files: int, *, target: str = "", duration: float = 0.0) -> Report:
    """Combine repository results into one portfolio report."""
    repositories = sorted(repositories, key=lambda r: (
        -VERDICTS.index(r.verdict) if r.verdict in VERDICTS else -1, r.trust_score.overall_score, -r.score, r.name,
    ))
    scores = [r.trust_score for r in repositories]
    overall_trust = _average([s.overall_score for s in scores])
    overall_risk = max((r.score for r in repositories), default=0)
    verdict, message = portfolio_verdict((r.verdict for r in repositories), overall_trust)

    footprint = PermissionFootprint(**{
        name: max_level(getattr(r.permission_footprint, name) for r in repositories)
        for name in PermissionFootprint.model_fields
    })
    trust = TrustScoreReport(
        overall_score=overall_trust,
        code_safety=_average([s.code_safety for s in scores]),
        supply_chain_safety=_average([s.supply_chain_safety for s in scores]),
        secrets_hygiene=_average([s.secrets_hygiene for s in scores]),
        network_risk=_average([s.network_risk for s in scores]),
        container_security=_average([s.container_security for s in scores]),
        agent_safety=_average([s.agent_safety for s in scores]),
        reasons=_unique(reason for s in scores for reason in s.reasons),
        top_risks=_unique(risk for s in scores for risk in s.top_risks),
        most_common_behaviors=_unique(behavior for s in scores for behavior in s.most_common_behaviors),
    )
    rule_ids = {f.id for r in repositories for f in (*r.findings, *r.observations)}
    return Report(
        score=overall_risk,
        risk=get_risk_level(overall_risk),
        findings=[f for r in repositories for f in r.findings],
        trust_score=trust,
        runtime_verification=repositories[0].runtime_verification if len(repositories) == 1 else None,
        project_type="Portfolio",
        permission_footprint=footprint,
        executive_summary=ExecutiveSummary(verdict=verdict, message=message),
        repositories=repositories,
        portfolio_summary=PortfolioSummary(
            total_repositories=len(repositories),
            total_files=total_files,
            overall_trust_score=overall_trust,
            lowest_trust_score=min((s.overall_score for s in scores), default=overall_trust),
            overall_risk_score=overall_risk,
            overall_risk_level=get_risk_level(overall_risk),
            verdict=verdict,
            message=message,
        ),
        metadata=ScanMetadata(
            tool_version=__version__,
            target=target,
            generated_at=datetime.now(UTC).isoformat(timespec="seconds"),
            duration_seconds=round(duration, 2),
        ),
        rules={
            rule.id: RuleInfo(title=rule.title, description=rule.description, remediation=rule.remediation, cwe=rule.cwe)
            for rule in rules_for(rule_ids)
        },
    )


def package_findings(package: PackageInfo, file: str) -> list[Finding]:
    """Warnings that follow from the registry entry alone."""
    findings = []
    label = f"{package.registry} package '{package.name}'"
    if package.first_published:
        age = (date.today() - date.fromisoformat(package.first_published)).days
        if age < 30:
            findings.append(make_finding("DEP008", file, 1, f"The {label} was first published {max(age, 0)} days ago, on {package.first_published}"))
    if package.deprecated:
        findings.append(make_finding("DEP009", file, 1, f"Version {package.version} of the {label} should not be used: {package.deprecated}"))
    return findings


def scan_discovered(
    discovery: Discovery,
    options: ScanOptions,
    events: ScanEvents | None = None,
    *,
    target: str = "",
    package: PackageInfo | None = None,
) -> Report:
    """Scan repositories that :func:`discover` has already found."""
    events = events or ScanEvents()
    started = time.monotonic()
    roots = [item.root for item in discovery.targets]
    reports = []
    for index, item in enumerate(discovery.targets, 1):
        events.repository_started(item.name, index, len(discovery.targets))
        nested = [root for root in roots if root != item.root and item.root in root.parents]
        reports.append(scan_repository(item, options, nested, events, package=package if not item.relative_root else None))
    report = build_report(reports, discovery.total_files, target=target, duration=time.monotonic() - started)
    report.metadata.package = package
    return report


def scan(
    scan_path: Path,
    options: ScanOptions | None = None,
    events: ScanEvents | None = None,
    *,
    name: str | None = None,
    target: str | None = None,
    package: PackageInfo | None = None,
) -> Report:
    """Scan a directory or file and return the complete report.

    ``name``, ``target`` and ``package`` describe where a temporary copy came from.
    """
    options = options or ScanOptions()
    shown = target or str(scan_path)
    discovery = discover(Path(scan_path), name=name, display_path=target, exclude=options.exclude)
    if not discovery.targets:
        raise ScanError(f"No supported files found in {shown}")
    return scan_discovered(discovery, options, events, target=shown, package=package)
