import pytest

from pwd_audit.checks.nist import NistComplianceCheck
from pwd_audit.models import AnalysisContext, Severity


@pytest.mark.parametrize(
    ("password", "mfa", "expected_severity"),
    [
        ("abc123", False, Severity.CRITICAL),          # < 8 sin MFA
        ("diez_chars", False, Severity.HIGH),          # 8..14 sin MFA
        ("abc123", True, Severity.CRITICAL),           # < 8 con MFA
    ],
)
def test_nist_rejects_short_passwords(
    password: str,
    mfa: bool,
    expected_severity: Severity,
) -> None:
    check = NistComplianceCheck()
    result = check.evaluate(password, AnalysisContext(mfa_enabled=mfa))

    assert len(result.findings) == 1
    assert result.findings[0].check_id == "NIST_MIN_LENGTH"
    assert result.findings[0].severity == expected_severity
    assert result.metrics["nist_length_ok"] is False


@pytest.mark.parametrize(
    ("password", "mfa"),
    [
        ("ocho1234", True),                            # >= 8 con MFA
        ("quince_caracteres", False),                  # >= 15 sin MFA
    ],
)
def test_nist_accepts_compliant_length(password: str, mfa: bool) -> None:
    check = NistComplianceCheck()
    result = check.evaluate(password, AnalysisContext(mfa_enabled=mfa))

    assert result.findings == []
    assert result.metrics["nist_length_ok"] is True
