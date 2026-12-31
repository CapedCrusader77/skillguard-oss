import hashlib

from pydantic import BaseModel, Field


class Finding(BaseModel):
    id: str = Field(..., description="Unique vulnerability rule ID (e.g., CMD001)")
    severity: str = Field(..., description="Risk severity level: CRITICAL, HIGH, MEDIUM, or LOW")
    confidence: str = Field("HIGH", description="Confidence level: HIGH, MEDIUM, or LOW")
    category: str = Field(..., description="Risk category (e.g., COMMAND_EXECUTION)")
    file: str = Field(..., description="Relative path of the scanned file")
    line: int = Field(..., description="Line number of detection (1-indexed)")
    message: str = Field(..., description="Human-readable description of the risk")
    snippet: str | None = Field(None, description="Source line of the detection, with credentials masked")
    occurrences: int = Field(1, description="Number of detections merged into this entry")
    in_tests: bool = Field(False, description="Found only in the project's own tests, which users do not run")
    fingerprint: str | None = Field(None, description="Stable identity that survives unrelated line shifts")

    def compute_fingerprint(self, ordinal: int = 0, *, scope: str = "", code: str | None = None) -> str:
        """Identity based on rule, file, and code, not on the line number.

        ``scope`` separates repositories of one portfolio, and ``ordinal``
        separates identical lines within one file.
        """
        text = " ".join((code if code is not None else self.snippet or self.message).split())
        raw = "\x1f".join((self.id, scope, self.file, text, str(ordinal)))
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]


def make_finding(
    rule_id: str,
    file: str,
    line: int,
    message: str | None = None,
    *,
    confidence: str = "HIGH",
    severity: str | None = None,
) -> Finding:
    """Create a finding whose severity and category come from the rule catalog."""
    from skillguard.core.rules import RULES

    rule = RULES[rule_id]
    return Finding(
        id=rule_id,
        severity=severity or rule.severity,
        confidence=confidence,
        category=rule.category,
        file=file,
        line=max(1, line),
        message=message or rule.title,
    )
