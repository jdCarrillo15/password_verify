from collections.abc import Iterable

from pwd_audit.core.base import PasswordCheck
from pwd_audit.core.scoring import ScoreCalculator
from pwd_audit.models import (
    AnalysisContext,
    AnalysisReport,
    Finding,
    Severity,
)

SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


class PasswordAnalyzer:
    """Orquesta verificadores y construye el reporte consolidado."""

    def __init__(
        self,
        checks: Iterable[PasswordCheck],
        scorer: ScoreCalculator | None = None,
    ) -> None:
        self._checks = list(checks)
        self._scorer = scorer or ScoreCalculator()

    def analyze(
        self,
        password: str,
        context: AnalysisContext | None = None,
    ) -> AnalysisReport:
        ctx = context or AnalysisContext()
        all_findings: list[Finding] = []
        merged_metrics: dict[str, float | int | str | bool] = {}
        skipped_checks: dict[str, str] = {}

        for check in self._checks:
            if check.requires_network and ctx.offline_mode:
                skipped_checks[check.name] = "Omitido por modo offline"
                continue

            result = check.evaluate(password, ctx)
            if result.skipped:
                skipped_checks[check.name] = result.skip_reason or "Omitido"
                continue

            all_findings.extend(result.findings)
            merged_metrics.update(result.metrics)

        all_findings.sort(key=lambda f: SEVERITY_ORDER[f.severity])

        entropy_bits = self._scorer.compute_effective_entropy(
            length=len(password),
            metrics=merged_metrics,
            findings=all_findings,
        )
        merged_metrics["effective_entropy_bits"] = entropy_bits

        score, strength = self._scorer.compute_score(
            entropy_bits=entropy_bits,
            findings=all_findings,
        )
        crack_times = self._scorer.estimate_crack_times(entropy_bits)


        return AnalysisReport(
            length=len(password),
            score=score,
            strength=strength,
            effective_entropy_bits=round(entropy_bits, 2),
            findings=all_findings,
            crack_times=crack_times,
            metrics=merged_metrics,
            skipped_checks=skipped_checks,
        )
    
