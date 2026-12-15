from pwd_audit.core.scoring import ScoreCalculator
from pwd_audit.models import Finding, Severity, StrengthLevel


def test_hibp_pwned_collapses_entropy_and_caps_score() -> None:
    scorer = ScoreCalculator()
    pwned = Finding(
        check_id="HIBP_PWNED",
        severity=Severity.CRITICAL,
        message="Filtrada",
        recommendation="Cambiar",
        penalty=85,
    )

    entropy = scorer.compute_effective_entropy(
        length=20,
        metrics={"theoretical_entropy_bits": 120.0, "hibp_pwned_count": 500},
        findings=[pwned],
    )
    score, level = scorer.compute_score(entropy, [pwned])

    assert entropy == 4.0
    assert score <= 10
    assert level == StrengthLevel.VERY_WEAK


def test_critical_finding_caps_score_at_35() -> None:
    scorer = ScoreCalculator()
    critical = Finding(
        check_id="CONTEXT_USER_DATA",
        severity=Severity.CRITICAL,
        message="Contiene usuario",
        recommendation="Quitar usuario",
        penalty=10,
    )

    score, _ = scorer.compute_score(entropy_bits=90.0, findings=[critical])
    assert score <= 35


def test_crack_time_estimation_handles_extreme_entropy_without_overflow() -> None:
    scorer = ScoreCalculator()

    weak_estimates = scorer.estimate_crack_times(4.0)
    strong_estimates = scorer.estimate_crack_times(600.0)

    assert weak_estimates[-1].display_time == "Instantáneo (< 1 segundo)"
    assert all(est.display_time == "Millones de años" for est in strong_estimates)
