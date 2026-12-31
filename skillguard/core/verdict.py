"""Single source of truth for repository and portfolio verdicts."""

from __future__ import annotations

from collections.abc import Iterable

from skillguard.models.finding import Finding
from skillguard.models.risk import RiskLevel

SAFE = "SAFE"
REVIEW = "REVIEW RECOMMENDED"
HIGH_RISK = "HIGH RISK"
DANGEROUS = "DANGEROUS"

# Ordered from most to least trustworthy.
VERDICTS = (SAFE, REVIEW, HIGH_RISK, DANGEROUS)

# Lowest and highest score of each verdict. The two are read together, so
# "95 out of 100" must never appear next to DANGEROUS.
SCORE_BANDS = {SAFE: (85, 100), REVIEW: (60, 84), HIGH_RISK: (40, 59), DANGEROUS: (0, 39)}

_AI_VERDICTS = {
    "SAFE": SAFE,
    "REVIEW REQUIRED": REVIEW,
    "REVIEW RECOMMENDED": REVIEW,
    "HIGH RISK": HIGH_RISK,
    "DANGEROUS": DANGEROUS,
}

PORTFOLIO_MESSAGES = {
    DANGEROUS: "At least one of these has critical findings and should not be used until they are resolved.",
    HIGH_RISK: "At least one of these needs a careful review before anyone uses it.",
    REVIEW: "Nothing here is proven harmful, but at least one of these needs a look before you trust it.",
    SAFE: "None of these has high or critical findings.",
}


def worst(verdicts: Iterable[str]) -> str:
    """The least trustworthy verdict; unknown values count as needing review."""
    ranked = [verdict if verdict in VERDICTS else REVIEW for verdict in verdicts]
    return max(ranked, key=VERDICTS.index, default=SAFE)


def repository_verdict(
    trust: int,
    risk: RiskLevel,
    findings: Iterable[Finding],
    *,
    ai_verdict: str | None = None,
    verification_incomplete: bool = False,
    coverage_incomplete: bool = False,
) -> str:
    """Decide the verdict for one repository.

    An AI opinion can only make the outcome stricter. The model reads text
    written by the author of the scanned project, so letting it relax a static
    finding would let that author talk the scanner out of its result.
    """
    severities = {finding.severity.upper() for finding in findings}
    if trust < 40 or "CRITICAL" in severities:
        verdict = DANGEROUS
    elif trust < 60:
        verdict = HIGH_RISK
    elif verification_incomplete or coverage_incomplete:
        # Code that nobody looked at has not been shown to be safe.
        verdict = REVIEW
    elif trust >= 85 and risk == RiskLevel.LOW and "HIGH" not in severities:
        verdict = SAFE
    else:
        verdict = REVIEW
    if ai_verdict:
        verdict = worst([verdict, _AI_VERDICTS.get(ai_verdict.strip().upper(), REVIEW)])
    return verdict


def score_for_verdict(score: int, verdict: str) -> int:
    """Express a 0-100 score within the band of its verdict.

    Rescaling, rather than cutting off at the top of the band, keeps the order:
    a project with more problems always scores lower than one with fewer.
    """
    low, high = SCORE_BANDS.get(verdict, SCORE_BANDS[REVIEW])
    if verdict == SAFE:
        return max(low, min(high, score))
    return low + round(max(0, score - low) * (high - low) / (100 - low))


def portfolio_verdict(repository_verdicts: Iterable[str], overall_trust: int) -> tuple[str, str]:
    """Combine repository verdicts into the portfolio verdict and message."""
    verdict = worst(repository_verdicts)
    if overall_trust < 40:
        verdict = DANGEROUS
    elif overall_trust < 60:
        verdict = worst([verdict, HIGH_RISK])
    elif overall_trust < 85:
        verdict = worst([verdict, REVIEW])
    return verdict, PORTFOLIO_MESSAGES[verdict]
