from pathlib import Path

from skillguard.app import aggregate_findings
from skillguard.core.scoring import calculate_score
from skillguard.core.trust_score import calculate_trust_score
from skillguard.models.finding import Finding


def test_confidence_system():
    # Verify Finding confidence defaults to HIGH
    finding = Finding(
        id="CMD001",
        severity="HIGH",
        category="COMMAND_EXECUTION",
        file="app.py",
        line=10,
        message="subprocess.Popen detected"
    )
    assert finding.confidence == "HIGH"

def test_scoring_capping():
    # Use HIGH severity Popen calls (CMD001) for capping test
    # (LOW findings are capabilities and excluded from risk score)
    findings = [
        Finding(
            id="CMD001",
            severity="HIGH",
            category="COMMAND_EXECUTION",
            file="app.py",
            line=i,
            message="Popen detected"
        )
        for i in range(1, 51)
    ]

    # Base weight for CMD001 is 15.
    # Capped score formula: base_score + max(1, 0.2 * base_score) = 15 + 3 = 18
    score = calculate_score(findings)
    assert score == 18

def test_a_description_does_not_excuse_findings(tmp_path: Path):
    """The author writes the README, so its words must not change the score."""
    findings = [Finding(id="PER001", severity="HIGH", category="PERSISTENCE", file="app.py", line=5, message="writes to ~/.bashrc")]
    plain = calculate_score(findings, tmp_path)
    assert plain > 0
    for text in ("A security scanner for static analysis.", "A handy cli tool."):
        (tmp_path / "README.md").write_text(text, encoding="utf-8")
        assert calculate_score(findings, tmp_path) == plain
        assert calculate_trust_score(findings, tmp_path).code_safety == 85

def test_finding_aggregation():
    findings = [
        Finding(id="NET101", severity="LOW", category="NETWORK", file="app.js", line=5, message="fetch call detected"),
        Finding(id="NET101", severity="LOW", category="NETWORK", file="app.js", line=10, message="fetch call detected"),
        Finding(id="NET101", severity="LOW", category="NETWORK", file="app.js", line=15, message="fetch call detected"),
        # Different file, should not be aggregated with the above
        Finding(id="NET101", severity="LOW", category="NETWORK", file="worker.js", line=2, message="fetch call detected")
    ]

    aggregated = aggregate_findings(findings)
    assert len(aggregated) == 2

    # Find aggregated for app.js
    app_f = next(f for f in aggregated if f.file == "app.js")
    assert "fetch call detected (3 occurrences)" in app_f.message

    # Find aggregated for worker.js
    worker_f = next(f for f in aggregated if f.file == "worker.js")
    assert "fetch call detected" in worker_f.message
    assert "(" not in worker_f.message
