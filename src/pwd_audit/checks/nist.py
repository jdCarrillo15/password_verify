from pwd_audit.core.base import PasswordCheck
from pwd_audit.models import AnalysisContext, CheckResult, Finding, Severity


class NistComplianceCheck(PasswordCheck):
    name = "nist_sp_800_63b"
    description = "Valida requisitos de longitud y formato según NIST SP 800-63B-4."
    requires_network = False

    def evaluate(self, password: str, context: AnalysisContext) -> CheckResult:
        findings: list[Finding] = []
        min_length = 8 if context.mfa_enabled else 15

        if len(password) < min_length:
            findings.append(
                Finding(
                    check_id="NIST_MIN_LENGTH",
                    severity=Severity.HIGH if len(password) >= 8 else Severity.CRITICAL,
                    message=f"Longitud insuficiente ({len(password)} caracteres; mínimo sugerido: {min_length}).",
                    recommendation=f"Usa al menos {min_length} caracteres, por ejemplo una frase de 4 o más palabras no relacionadas.",
                    penalty=35 if len(password) < 8 else 20,
                )
            )

        return CheckResult(
            check_name=self.name,
            findings=findings,
            metrics={"nist_min_length": min_length, "nist_length_ok": len(password) >= min_length},
        )
