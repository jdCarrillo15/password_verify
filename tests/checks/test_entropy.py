from pwd_audit.checks.entropy import EntropyCheck
from pwd_audit.models import AnalysisContext, Severity


def test_entropy_flags_low_diversity() -> None:
    result = EntropyCheck().evaluate("aaaaaaaaaaaa", AnalysisContext())

    ids = {f.check_id for f in result.findings}
    assert "ENTROPY_LOW_DIVERSITY" in ids
    assert result.metrics["unique_chars"] == 1
    assert result.metrics["shannon_efficiency"] == 0.0


def test_entropy_flags_numeric_only_passwords() -> None:
    result = EntropyCheck().evaluate("4829104728", AnalysisContext())

    assert len(result.findings) == 1
    assert result.findings[0].check_id == "ENTROPY_NUMERIC_ONLY"
    assert result.findings[0].severity == Severity.HIGH
    assert result.metrics["charset_size"] == 10


def test_entropy_clean_on_diverse_random_password() -> None:
    result = EntropyCheck().evaluate("kX9#mP2%vL6&qR9*zT", AnalysisContext())

    assert result.findings == []
    assert result.metrics["charset_classes"] == 4
    assert result.metrics["charset_size"] == 94
    assert result.metrics["theoretical_entropy_bits"] > 100
