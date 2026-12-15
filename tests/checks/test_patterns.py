import pytest

from pwd_audit.checks.patterns import PatternCheck
from pwd_audit.models import AnalysisContext


@pytest.mark.parametrize("password", ["qwerty", "qweasd", "1qaz2wsx", "!QAZ2wsx"])
def test_detects_keyboard_walks(password: str) -> None:
    result = PatternCheck().evaluate(password, AnalysisContext())

    ids = {f.check_id for f in result.findings}
    assert "PATTERN_KEYBOARD_WALK" in ids
    assert result.metrics["keyboard_walks_count"] >= 1


def test_numeric_row_not_double_counted_as_sequence() -> None:
    result = PatternCheck().evaluate("123456", AnalysisContext())

    ids = {f.check_id for f in result.findings}
    assert "PATTERN_KEYBOARD_WALK" in ids
    assert "PATTERN_SEQUENCE" not in ids


@pytest.mark.parametrize("password", ["abcd99", "miClavezyxw"])
def test_detects_alphabetic_sequences(password: str) -> None:
    result = PatternCheck().evaluate(password, AnalysisContext())

    ids = {f.check_id for f in result.findings}
    assert "PATTERN_SEQUENCE" in ids


@pytest.mark.parametrize("password", ["Holaaa1!", "solsolsol", "abcabc"])
def test_detects_repetitions(password: str) -> None:
    result = PatternCheck().evaluate(password, AnalysisContext())

    ids = {f.check_id for f in result.findings}
    assert "PATTERN_REPETITION" in ids


def test_full_date_takes_precedence_over_year() -> None:
    result = PatternCheck().evaluate("Clave_15/08/1998", AnalysisContext())

    ids = {f.check_id for f in result.findings}
    assert "PATTERN_FULL_DATE" in ids
    assert "PATTERN_YEAR" not in ids


def test_leetspeak_detects_embedded_but_ignores_trailing_digits() -> None:
    check = PatternCheck()

    leet_res = check.evaluate("P@ssw0rd", AnalysisContext())
    assert leet_res.metrics["has_leetspeak"] is True

    normal_res = check.evaluate("Clave2026!", AnalysisContext())
    assert normal_res.metrics["has_leetspeak"] is False
    assert "PATTERN_YEAR" in {f.check_id for f in normal_res.findings}


def test_clean_random_password_triggers_no_patterns() -> None:
    result = PatternCheck().evaluate("kX9#mP2%vL6&qR9*zT", AnalysisContext())
    assert result.findings == []
