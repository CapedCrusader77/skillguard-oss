from pathlib import Path
from typing import List
from skillguard.core.rules import RULES
from skillguard.models.finding import Finding
from skillguard.models.risk import RiskLevel, get_risk_level
from skillguard.analysis.context_analyzer import ContextAnalyzer, ProjectContext

# Risk weight per rule, derived from the catalog so a new rule cannot be
# forgotten here and silently score zero.
ID_SCORES = {rule_id: rule.weight for rule_id, rule in RULES.items()}

def calculate_score(findings: List[Finding], repo_path: Path = None) -> int:
    """
    Calculate the total risk score by summing the weights of all HIGH and CRITICAL findings.
    LOW and MEDIUM findings are capabilities and excluded from risk score.
    """
    security_findings = [f for f in findings if f.severity.upper() in {"HIGH", "CRITICAL"}]
    
    # 1. Determine project context
    project_context = ProjectContext.GENERIC
    if repo_path:
        try:
            project_context = ContextAnalyzer().analyze_context(repo_path)
        except Exception:
            pass

    # Filesystem rule IDs to exempt if scanned repository is a security scanner or CLI tool
    filesystem_exempt_ids = {
        "FIL001", "FIL002", "FIL003", "FIL004",  # Python
        "FIL101", "FIL102", "FIL103"              # JS/TS
    }

    counts = {}
    for f in security_findings:
        if project_context in {ProjectContext.SECURITY_SCANNER, ProjectContext.CLI_TOOL} and f.id in filesystem_exempt_ids:
            continue
        counts[f.id] = counts.get(f.id, 0) + 1
        
    total_score = 0
    for fid, count in counts.items():
        base_score = ID_SCORES.get(fid, 0)
        if count >= 2:
            total_score += base_score + max(1, int(0.2 * base_score))
        elif count == 1:
            total_score += base_score
            
    return total_score

def evaluate_risk(findings: List[Finding], repo_path: Path = None) -> tuple[int, RiskLevel]:
    """
    Calculate risk score and evaluate the overall RiskLevel.
    """
    score = calculate_score(findings, repo_path)
    risk_level = get_risk_level(score)
    return score, risk_level
