from pwd_audit.checks.dictionary import DictionaryAndContextCheck
from pwd_audit.checks.entropy import EntropyCheck
from pwd_audit.checks.hibp import HibpBreachCheck
from pwd_audit.checks.nist import NistComplianceCheck
from pwd_audit.checks.patterns import PatternCheck
from pwd_audit.core.engine import PasswordAnalyzer
from pwd_audit.models import AnalysisContext, Severity, StrengthLevel


def _build_offline_analyzer() -> PasswordAnalyzer:
    return PasswordAnalyzer(
        checks=[
            NistComplianceCheck(),
            EntropyCheck(),
            PatternCheck(),
            DictionaryAndContextCheck(),
            HibpBreachCheck(),
        ]
    )


def test_engine_skips_network_checks_in_offline_mode() -> None:
    analyzer = _build_offline_analyzer()
    report = analyzer.analyze("kX9#mP2%vL6&qR9*zT", AnalysisContext(offline_mode=True))

    assert "hibp_pwned_passwords" in report.skipped_checks
    assert report.strength in (StrengthLevel.STRONG, StrengthLevel.VERY_STRONG)


def test_engine_ranks_passwords_consistently() -> None:
    analyzer = _build_offline_analyzer()
    ctx = AnalysisContext(offline_mode=True, user_inputs=("juan",))

    weak = analyzer.analyze("Juan1234!", ctx)
    passphrase = analyzer.analyze("verano-musica-estrella-familia", ctx)
    strong = analyzer.analyze("kX9#mP2%vL6&qR9*zT", ctx)

    assert weak.score < passphrase.score
    assert weak.score < strong.score
    assert strong.score >= 85


def test_engine_sorts_findings_by_severity() -> None:
    analyzer = _build_offline_analyzer()
    report = analyzer.analyze(
        "Juan2026",
        AnalysisContext(offline_mode=True, user_inputs=("juan",)),
    )

    order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
    ranks = [order.index(f.severity) for f in report.findings]
    assert ranks == sorted(ranks)
