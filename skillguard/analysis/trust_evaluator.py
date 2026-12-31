
from skillguard.analysis.models import BehaviorProfile, ClaimedCategory, EvaluationReport, ProjectClaims
from skillguard.core.credentials import is_common_variable

ALLOWED_BEHAVIORS = {
    ClaimedCategory.WEATHER: {"network_access"},
    ClaimedCategory.FILESYSTEM: {"filesystem_access"},
    ClaimedCategory.DATABASE: {"database_access", "filesystem_access"},
    ClaimedCategory.EMAIL: {"network_access", "email_access"},
    ClaimedCategory.GITHUB: {"network_access"},
    ClaimedCategory.SLACK: {"network_access"},
    ClaimedCategory.DISCORD: {"network_access"},
    ClaimedCategory.SEARCH: {"network_access"},
    ClaimedCategory.WEB_SCRAPING: {"network_access"},
    ClaimedCategory.BROWSER_AUTOMATION: {"network_access", "browser_automation"},
    ClaimedCategory.CODE_GENERATION: {"filesystem_access"},
    ClaimedCategory.AGENT_FRAMEWORK: {"network_access", "filesystem_access", "credential_access"},
    ClaimedCategory.KNOWLEDGE_BASE: {"network_access", "filesystem_access", "database_access"},
    ClaimedCategory.MONITORING: {"network_access", "filesystem_access"},
    ClaimedCategory.ANALYTICS: {"network_access"},
    ClaimedCategory.OTHER: {"filesystem_access", "network_access"},
}

class TrustEvaluator:
    def evaluate(self, claims: ProjectClaims, behavior: BehaviorProfile) -> EvaluationReport:
        expected: set[str] = set()
        for cat in claims.categories:
            allowed = ALLOWED_BEHAVIORS.get(cat, set())
            expected.update(allowed)

        mismatches: list[str] = []
        deductions = 0

        # Check mismatches
        if behavior.filesystem_access and ("filesystem_access" not in expected or claims.denies_files):
            mismatches.append("Undeclared filesystem access")
            deductions += 30

        # An API client that documents WEATHER_API_KEY has declared that it uses it.
        undocumented = [
            name for name in behavior.credential_variables
            # A bundle can leave only the end of a name: "_API_TOKEN" or "API_KEY".
            if not any(known == name or known.endswith(f"_{name.lstrip('_')}") for known in claims.documented_variables)
        ]
        names_known = behavior.only_reads_variables and bool(behavior.credential_variables)
        if behavior.credential_access and "credential_access" not in expected and not (names_known and not undocumented):
            mismatches.append("Undeclared credential access")
            # An unmentioned setting of its own is untidy. Reading keys that
            # belong to other programs, or files that hold them, is not.
            own_settings = names_known and not any(is_common_variable(name) for name in undocumented)
            deductions += 10 if own_settings else 30

        if behavior.command_execution and claims.declares_commands is False:
            mismatches.append("Undeclared command execution")
            deductions += 25

        if behavior.browser_automation and "browser_automation" not in expected:
            mismatches.append("Undeclared browser automation")
            deductions += 20

        if behavior.database_access and "database_access" not in expected:
            mismatches.append("Undeclared database usage")
            deductions += 20

        if behavior.email_access and "email_access" not in expected:
            mismatches.append("Undeclared email usage")
            deductions += 20

        if behavior.network_access and ("network_access" not in expected or claims.denies_network):
            mismatches.append("Undeclared network access")
            deductions += 20

        # Calculate score from base 95
        trust_score = max(0, 95 - deductions)

        # Verdict assignment
        if trust_score < 50:
            verdict = "Behavior exceeds declared functionality"
        elif trust_score < 80:
            verdict = "Behavior partially exceeds declared functionality"
        else:
            verdict = "Behavior matches declared purpose"

        return EvaluationReport(
            claimed_purpose=claims.claimed_purpose,
            claimed_categories=claims.categories,
            undocumented_variables=undocumented if "Undeclared credential access" in mismatches else [],
            observed_behavior=behavior,
            mismatches=mismatches,
            trust_score=trust_score,
            verdict=verdict
        )
