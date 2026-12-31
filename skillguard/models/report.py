from enum import Enum
from typing import Dict, List, Optional
from pydantic import BaseModel, Field
from skillguard.models.finding import Finding
from skillguard.models.risk import RiskLevel
from skillguard.core.trust_score import TrustScoreReport
from skillguard.analysis.models import EvaluationReport
from skillguard.analysis.runtime_verification import RuntimeVerificationReport

REPORT_SCHEMA_VERSION = "2.0"

class PermissionLevel(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    NONE = "NONE"

class PermissionFootprint(BaseModel):
    network_access: PermissionLevel = PermissionLevel.NONE
    filesystem_access: PermissionLevel = PermissionLevel.NONE
    environment_access: PermissionLevel = PermissionLevel.NONE
    database_access: PermissionLevel = PermissionLevel.NONE
    browser_automation: PermissionLevel = PermissionLevel.NONE
    command_execution: PermissionLevel = PermissionLevel.NONE
    container_management: PermissionLevel = PermissionLevel.NONE
    git_operations: PermissionLevel = PermissionLevel.NONE

class ExecutiveSummary(BaseModel):
    verdict: str = Field(..., description="SAFE, REVIEW RECOMMENDED, HIGH RISK, or DANGEROUS")
    message: str = Field(..., description="Short explanation sentence")

class RuleInfo(BaseModel):
    """What a rule means and how to fix it, copied from the rule catalog."""

    title: str
    description: str
    remediation: str
    cwe: Optional[str] = None

class SkippedDirectory(BaseModel):
    path: str
    source_files: int = Field(..., description="Source files inside that were not scanned")

class ScanCoverage(BaseModel):
    """What was and was not looked at, so silence is never mistaken for safety."""

    files_scanned: int = 0
    full_analysis: bool = Field(False, description="Whether supply-chain and secret analyzers ran")
    skipped_directories: List[SkippedDirectory] = Field(default_factory=list)
    failed_checks: List[str] = Field(default_factory=list, description="Checks that stopped with an error")

class RepositoryReport(BaseModel):
    name: str = Field(..., description="Repository directory name")
    path: str = Field(..., description="Absolute path of the repository")
    relative_root: str = Field("", description="Location below the scan target; empty for the target itself")
    score: int = Field(..., description="Repository risk score")
    risk: RiskLevel = Field(..., description="Repository risk level")
    trust_score: TrustScoreReport = Field(..., description="Detailed Trust Score breakdown")
    permission_footprint: PermissionFootprint = Field(..., description="Permissions footprint summary")
    findings: List[Finding] = Field(default_factory=list, description="HIGH and CRITICAL security findings for this repository")
    observations: List[Finding] = Field(default_factory=list, description="LOW and MEDIUM findings, merged per file; they describe capabilities and do not affect the risk score")
    suppressed: int = Field(0, description="Findings hidden by a baseline or configuration")
    coverage: Optional[ScanCoverage] = Field(None, description="What was scanned and what was skipped")
    evaluation_report: Optional[EvaluationReport] = Field(None, description="Claim vs Behavior Evaluation Report")
    runtime_verification: Optional[RuntimeVerificationReport] = Field(None, description="Claim vs Runtime Verification Report")
    project_type: str = Field("Generic", description="Profiled project type")
    verdict: str = Field(..., description="SAFE, REVIEW RECOMMENDED, HIGH RISK, or DANGEROUS")
    verdict_reasons: List[str] = Field(default_factory=list, description="Why the verdict is not SAFE, most important first")

class PortfolioSummary(BaseModel):
    total_repositories: int = Field(..., description="Total repositories scanned")
    total_files: int = Field(..., description="Total source files scanned")
    overall_trust_score: int = Field(..., description="Overall average trust score")
    overall_risk_score: int = Field(..., description="Overall maximum/aggregated risk score")
    overall_risk_level: RiskLevel = Field(..., description="Overall risk level")
    verdict: str = Field(..., description="SAFE, REVIEW RECOMMENDED, HIGH RISK, or DANGEROUS")
    message: str = Field(..., description="Summary verdict message")

class PackageInfo(BaseModel):
    """What a package registry says about a scanned package."""

    registry: str = Field(..., description="npm or pypi")
    name: str
    version: str = ""
    published: str = Field("", description="Date of this version")
    first_published: str = Field("", description="Date of the first version")
    releases: int = 0
    maintainers: Optional[int] = None
    deprecated: str = Field("", description="Why the package was deprecated or withdrawn, if it was")
    repository: str = ""
    has_install_script: bool = False
    attested: bool = Field(False, description="The registry holds a provenance attestation for this version")

class ScanMetadata(BaseModel):
    schema_version: str = REPORT_SCHEMA_VERSION
    tool_version: str = ""
    target: str = Field("", description="Path or URL that was scanned")
    kind: str = Field("scan", description="'scan' for one target, 'audit' for everything installed on a computer")
    generated_at: str = Field("", description="Completion time in UTC, ISO 8601")
    duration_seconds: float = 0.0
    package: Optional[PackageInfo] = Field(None, description="Registry details when a published package was scanned")

class Report(BaseModel):
    # Root level fields (for backward compatibility)
    score: int = Field(..., description="Aggregated risk score")
    risk: RiskLevel = Field(..., description="Overall risk level")
    findings: List[Finding] = Field(default_factory=list, description="List of actual high/critical security findings")
    trust_score: Optional[TrustScoreReport] = Field(None, description="Detailed Trust Score breakdown")
    evaluation_report: Optional[EvaluationReport] = Field(None, description="Claim vs Behavior Evaluation Report")
    runtime_verification: Optional[RuntimeVerificationReport] = Field(None, description="Claim vs Runtime Verification Report")
    project_type: str = Field("Generic", description="Profiled project type")
    permission_footprint: PermissionFootprint = Field(default_factory=PermissionFootprint, description="Permissions footprint summary")
    executive_summary: ExecutiveSummary = Field(..., description="Executive summary status")

    # Repository-level risk isolation fields
    repositories: List[RepositoryReport] = Field(default_factory=list, description="Isolated per-repository scan results")
    portfolio_summary: Optional[PortfolioSummary] = Field(None, description="Aggregated summary of all scanned repositories")

    metadata: Optional[ScanMetadata] = Field(None, description="When, how, and on what the scan ran")
    rules: Dict[str, RuleInfo] = Field(default_factory=dict, description="Explanation of every rule that appears in this report")
