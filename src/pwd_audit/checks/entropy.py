from __future__ import annotations

import math
import string
from collections import Counter

from pwd_audit.core.base import PasswordCheck
from pwd_audit.models import AnalysisContext, CheckResult, Finding, Severity

_ASCII_LOWER = frozenset(string.ascii_lowercase)
_ASCII_UPPER = frozenset(string.ascii_uppercase)
_ASCII_DIGITS = frozenset(string.digits)
_ASCII_SYMBOLS = frozenset(string.punctuation)

# Estimación conservadora para caracteres fuera de ASCII (acentos, 'ñ', emojis)
# evitando inflar artificialmente el espacio de búsqueda con todo el estándar Unicode.
_UNICODE_EXTENDED_POOL = 32


class EntropyCheck(PasswordCheck):
    name = "entropy_analysis"
    description = "Calcula el espacio de caracteres, entropía teórica y diversidad de Shannon."
    requires_network = False

    def evaluate(self, password: str, context: AnalysisContext) -> CheckResult:
        length = len(password)
        if length == 0:
            return CheckResult(
                check_name=self.name,
                metrics={
                    "charset_size": 0,
                    "charset_classes": 0,
                    "unique_chars": 0,
                    "unique_ratio": 0.0,
                    "theoretical_entropy_bits": 0.0,
                    "shannon_entropy_bits": 0.0,
                    "shannon_efficiency": 0.0,
                },
            )

        charset_size, classes_used = self._estimate_charset(password)
        theoretical_bits = length * math.log2(charset_size) if charset_size > 1 else 0.0

        counts = Counter(password)
        unique_chars = len(counts)
        unique_ratio = unique_chars / length

        shannon_per_char = -sum(
            (count / length) * math.log2(count / length) for count in counts.values()
        )
        shannon_bits = shannon_per_char * length

        # Eficiencia relativa respecto al máximo de Shannon posible para esta longitud
        max_possible_per_char = math.log2(min(length, max(charset_size, 2)))
        shannon_efficiency = (
            min(1.0, shannon_per_char / max_possible_per_char)
            if length > 1 and max_possible_per_char > 0
            else 1.0
        )

        findings: list[Finding] = []

        if length >= 6 and unique_ratio <= 0.35:
            findings.append(
                Finding(
                    check_id="ENTROPY_LOW_DIVERSITY",
                    severity=Severity.HIGH,
                    message=f"Muy poca variedad de caracteres ({unique_chars} distintos en {length} posiciones).",
                    recommendation="Evita reutilizar los mismos pocos caracteres; la repetición reduce drásticamente el espacio de búsqueda real.",
                    penalty=20,
                )
            )

        if password.isdigit() and length < 16:
            findings.append(
                Finding(
                    check_id="ENTROPY_NUMERIC_ONLY",
                    severity=Severity.HIGH if length < 12 else Severity.MEDIUM,
                    message="La contraseña contiene únicamente dígitos (alfabeto muy reducido de 10 símbolos).",
                    recommendation="Combina letras o palabras aleatorias; una clave solo numérica requiere mucha mayor longitud para resistir ataques offline.",
                    penalty=20 if length < 12 else 10,
                )
            )

        return CheckResult(
            check_name=self.name,
            findings=findings,
            metrics={
                "charset_size": charset_size,
                "charset_classes": classes_used,
                "unique_chars": unique_chars,
                "unique_ratio": round(unique_ratio, 3),
                "theoretical_entropy_bits": round(theoretical_bits, 2),
                "shannon_entropy_bits": round(shannon_bits, 2),
                "shannon_efficiency": round(shannon_efficiency, 3),
            },
        )

    @staticmethod
    def _estimate_charset(password: str) -> tuple[int, int]:
        has_lower = any(ch in _ASCII_LOWER for ch in password)
        has_upper = any(ch in _ASCII_UPPER for ch in password)
        has_digit = any(ch in _ASCII_DIGITS for ch in password)
        has_symbol = any(ch in _ASCII_SYMBOLS for ch in password)
        has_space = any(ch.isspace() for ch in password)
        has_unicode = any(ord(ch) > 127 for ch in password)

        pool = 0
        classes = 0
        if has_lower:
            pool += 26
            classes += 1
        if has_upper:
            pool += 26
            classes += 1
        if has_digit:
            pool += 10
            classes += 1
        if has_symbol:
            pool += len(_ASCII_SYMBOLS)
            classes += 1
        if has_space:
            pool += 1
            if not has_symbol:
                classes += 1
        if has_unicode:
            pool += _UNICODE_EXTENDED_POOL
            classes += 1

        return max(pool, 1), classes
