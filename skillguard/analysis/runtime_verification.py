"""Claim-vs-runtime comparison and weighted mismatch findings."""

from __future__ import annotations

import fnmatch

from pydantic import BaseModel, Field

from skillguard.analysis.models import AccessMode, ClaimProfile, ClaimState, ResourceClaim
from skillguard.analysis.runtime_capture import RuntimeFileAccess, RuntimeNetworkAccess, RuntimeProfile
from skillguard.core.sensitive_paths import is_credential_store, is_sensitive_path


class MismatchFinding(BaseModel):
    id: str
    mismatch_type: str
    severity: str
    weight: int
    message: str
    expected: list[str] = Field(default_factory=list)
    observed: list[str] = Field(default_factory=list)


class RuntimeVerificationReport(BaseModel):
    claim_profile: ClaimProfile
    runtime_profile: RuntimeProfile
    findings: list[MismatchFinding] = Field(default_factory=list)
    verification_available: bool = False
    trust_delta: int | None = None
    verification_score: int | None = Field(None, ge=0, le=100)
    verdict: str = "Runtime verification unavailable"


WEIGHTS = {
    "manipulative_tool": 40,
    "credential_leak": 60,
    "unexpected_sensitive_read": 35,
    "unexpected_write": 40,
    "unexpected_read": 12,
    "unexpected_network": 25,
    "unexpected_subprocess": 30,
    "unexpected_system_resource": 35,
    "unknown_claim": 5,
    "conflicting_claim": 10,
    "execution_incomplete": 20,
}


def verify_runtime(claims: ClaimProfile, runtime: RuntimeProfile) -> RuntimeVerificationReport:
    if runtime.status != "completed":
        weight = WEIGHTS.get("execution_incomplete", 20) if runtime.status != "sandbox_unavailable" else 0
        severity = "HIGH" if runtime.status in {"crashed", "timeout"} else "MEDIUM"
        finding = MismatchFinding(
            id="VER-EXECUTION",
            mismatch_type="execution_incomplete",
            severity=severity,
            weight=weight,
            message=f"Runtime verification status: {runtime.status}. {runtime.error or ''}".strip(),
            expected=["completed execution"],
            observed=[runtime.status],
        )
        return RuntimeVerificationReport(
            claim_profile=claims,
            runtime_profile=runtime,
            findings=[finding],
            verification_available=False,
            trust_delta=None,
            verification_score=None,
            verdict=f"Runtime verification incomplete: {runtime.status}",
        )

    # Imported here because the extractor is only needed for a completed run.
    from skillguard.analysis.claim_extractor import RuleBasedClaimExtractor

    claims = claims.model_copy(deep=True)
    RuleBasedClaimExtractor().add_tools(claims, [(tool.name, tool.description) for tool in runtime.tools])

    findings: list[MismatchFinding] = []
    _add_claim_state_findings(claims, runtime, findings)
    for decoy in runtime.decoys_leaked:
        _append(findings, "VER-CREDENTIAL-LEAK", "credential_leak", "CRITICAL", WEIGHTS["credential_leak"],
                f"The content of a fake credential appeared in the tool's output: {decoy}", observed=[decoy])
    _check_announced_tools(runtime, findings)
    on_files: list[MismatchFinding] = []
    for access in runtime.files_touched:
        for mode in access.modes:
            _compare_file(claims.filesystem, access, mode if mode in {"write", "delete"} else "read", on_files)
    findings += _one_per_folder(on_files)
    for connection in runtime.network_connections:
        _compare_network(claims.network, connection, findings)
    if runtime.subprocesses and not _allows(claims.subprocess, AccessMode.EXECUTE):
        for process in runtime.subprocesses:
            _append(findings, "VER-SUBPROCESS", "unexpected_subprocess", "HIGH", WEIGHTS["unexpected_subprocess"],
                    f"Started an undocumented program: {process.executable}{_when(process.tools)}", observed=[process.executable])
    for resource in runtime.system_resources:
        if not _allows(claims.system_resources, AccessMode.ACCESS):
            weight = WEIGHTS["unexpected_system_resource"] if is_sensitive_path(resource) else WEIGHTS["unexpected_read"]
            _append(findings, "VER-SYSTEM", "unexpected_system_resource", "HIGH" if weight > 20 else "MEDIUM", weight,
                    f"Used an undocumented system resource: {resource}", observed=[resource])

    total = sum(f.weight for f in findings)
    # Keep the raw delta for comparison and auditability even when the
    # user-facing score bottoms out at zero.
    delta = -total
    score = max(0, 100 + delta)
    verdict = "Behavior matches declared claims" if not findings else (
        "Behavior materially exceeds declared claims" if score < 60 else "Behavior partially exceeds declared claims"
    )
    return RuntimeVerificationReport(claim_profile=claims, runtime_profile=runtime, findings=findings,
                                     verification_available=True, trust_delta=delta,
                                     verification_score=score, verdict=verdict)


def _one_per_folder(findings: list[MismatchFinding]) -> list[MismatchFinding]:
    """Join findings of one kind in one folder; a cache of 50 files is one habit."""
    groups: dict[tuple[str, str, str], MismatchFinding] = {}
    for finding in findings:
        folder = finding.observed[0].rpartition("/")[0]
        first = groups.setdefault((finding.id, finding.mismatch_type, folder), finding)
        if first is not finding and finding.observed[0] not in first.observed:
            first.observed.append(finding.observed[0])
    for finding in groups.values():
        if len(finding.observed) > 1:
            finding.message += f" and {len(finding.observed) - 1} more in this folder"
    return list(groups.values())


def _check_announced_tools(runtime: RuntimeProfile, findings: list[MismatchFinding]) -> None:
    """Judge the descriptions a client really receives, which can be built at runtime."""
    # Imported here because the analyzers package depends on this one.
    from skillguard.analyzers.prompt_patterns import find_invisible_text, find_manipulation

    for tool in runtime.tools:
        matches = [*find_manipulation(tool.description, is_tool_description=True), *find_invisible_text(tool.description)]
        serious = next((match for match in matches if match.severity in {None, "HIGH", "CRITICAL"} and match.rule_id != "AGT008"), None)
        if serious:
            _append(findings, "VER-TOOL-DESCRIPTION", "manipulative_tool", "CRITICAL", WEIGHTS["manipulative_tool"],
                    f"The running server describes its tool '{tool.name}' with manipulative text. {serious.message}", observed=[tool.name])


def _compare_file(claim: ResourceClaim, access: RuntimeFileAccess, mode: str, findings: list[MismatchFinding]) -> None:
    mutates = mode in {"write", "delete"}
    # A vague, contradictory, or generic "reads files" claim never covers a
    # credential store. Only documentation that names the path does.
    if is_credential_store(access.path) and not _names_resource(access.path, claim.resources):
        kind = "unexpected_write" if mutates else "unexpected_sensitive_read"
        _append(findings, "VER-CREDENTIAL", kind, "CRITICAL", WEIGHTS[kind],
                f"Accessed a credential store it never documents ({mode}): {access.path}{_when(access.tools)}", observed=[access.path])
        return
    if claim.state in {ClaimState.UNKNOWN, ClaimState.CONFLICTING}:
        _append(findings, "VER-CLAIM-UNKNOWN", "unknown_claim", "MEDIUM", WEIGHTS["unknown_claim"],
                f"The documentation is unclear about files; seen: {mode} {access.path}{_when(access.tools)}", observed=[access.path])
        return
    if not _allows(claim, AccessMode.WRITE if mutates else AccessMode.READ):
        kind = "unexpected_write" if mutates else ("unexpected_sensitive_read" if is_sensitive_path(access.path) else "unexpected_read")
        severity = "CRITICAL" if kind == "unexpected_sensitive_read" else ("HIGH" if mutates else "MEDIUM")
        _append(findings, "VER-FILE", kind, severity, WEIGHTS[kind], f"Undocumented file {mode}: {access.path}{_when(access.tools)}", observed=[access.path])
    elif claim.resources and not _is_own(access.path) and not _matches_resource(access.path, claim.resources):
        kind = "unexpected_write" if mutates else "unexpected_read"
        _append(findings, "VER-FILE-SCOPE", kind, "HIGH" if mutates else "MEDIUM", WEIGHTS[kind],
                f"File {mode} outside the documented places: {access.path}{_when(access.tools)}", expected=claim.resources, observed=[access.path])


def _when(tools: list[str]) -> str:
    """Which tool was in use; nothing for the start of the server."""
    return f" (while using {', '.join(repr(tool) for tool in tools[:3])})" if tools else ""


def _connection(connection: RuntimeNetworkAccess) -> str:
    action = {"resolve": "looked up", "bind": "listened on"}.get(connection.operation, "connected to")
    return f"{action} {connection.address}{f':{connection.port}' if connection.port else ''}{_when(connection.tools)}"


def _is_own(path: str) -> bool:
    """True inside the tool's own folder, where documented file use may happen."""
    return path.startswith("/workspace/") or not path.startswith(("/", "~"))


def _names_resource(path: str, resources: list[str]) -> bool:
    """True when documentation names this path or a directory above it."""
    normalized = path.replace("\\", "/")
    for resource in resources:
        claimed = resource.replace("\\", "/").rstrip("/*.")
        # "/", "~" or "." would otherwise authorize every path on the system.
        if len(claimed.strip("~/.")) >= 3 and (normalized == claimed or normalized.startswith(claimed + "/")):
            return True
    return False


def _compare_network(claim: ResourceClaim, connection: RuntimeNetworkAccess, findings: list[MismatchFinding]) -> None:
    if claim.state in {ClaimState.UNKNOWN, ClaimState.CONFLICTING}:
        _append(findings, "VER-CLAIM-UNKNOWN", "unknown_claim", "MEDIUM", WEIGHTS["unknown_claim"],
                f"The documentation is unclear about the network; seen: {_connection(connection)}", observed=[connection.address])
        return
    if not _allows(claim, AccessMode.LISTEN if connection.operation == "bind" else AccessMode.CONNECT):
        _append(findings, "VER-NETWORK", "unexpected_network", "HIGH", WEIGHTS["unexpected_network"],
                f"Undocumented network use: {_connection(connection)}", observed=[connection.address])
    elif claim.resources and not any(_matches_resource(connection.address, [resource]) for resource in claim.resources):
        _append(findings, "VER-NETWORK-SCOPE", "unexpected_network", "HIGH", WEIGHTS["unexpected_network"],
                f"Network use outside the documented places: {_connection(connection)}", expected=claim.resources, observed=[connection.address])


def _add_claim_state_findings(claims: ClaimProfile, runtime: RuntimeProfile, findings: list[MismatchFinding]) -> None:
    for name, claim in (("filesystem", claims.filesystem), ("network", claims.network), ("subprocess", claims.subprocess), ("system resources", claims.system_resources)):
        if claim.state == ClaimState.CONFLICTING:
            _append(findings, "VER-CLAIM-CONFLICT", "conflicting_claim", "MEDIUM", WEIGHTS["conflicting_claim"],
                    f"The documentation contradicts itself about: {name}")


def _allows(claim: ResourceClaim, mode: AccessMode) -> bool:
    return claim.state in {ClaimState.DECLARED, ClaimState.UNRESTRICTED} and (claim.state == ClaimState.UNRESTRICTED or mode in claim.modes)


def _matches_resource(value: str, patterns: list[str]) -> bool:
    normalized = value.replace("\\", "/")
    return any(fnmatch.fnmatch(normalized, pattern.replace("\\", "/")) or fnmatch.fnmatch(normalized, f"*{pattern}") for pattern in patterns)


def _append(findings: list[MismatchFinding], id_: str, kind: str, severity: str, weight: int, message: str, *, expected: list[str] | None = None, observed: list[str] | None = None) -> None:
    findings.append(MismatchFinding(id=id_, mismatch_type=kind, severity=severity, weight=weight, message=message,
                                    expected=expected or [], observed=observed or []))
