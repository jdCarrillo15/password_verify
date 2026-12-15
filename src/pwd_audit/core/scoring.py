from __future__ import annotations

import math
from collections.abc import Mapping, Sequence

from pwd_audit.models import CrackTimeEstimate, Finding, Severity, StrengthLevel

# Curva de referencia: (bits_entropia_efectiva, puntaje_base_0_100)
_ENTROPY_CURVE: tuple[tuple[float, float], ...] = (
    (0.0, 0.0),
    (20.0, 15.0),
    (36.0, 38.0),
    (50.0, 62.0),
    (65.0, 80.0),
    (80.0, 93.0),
    (100.0, 100.0),
)

# Tasas ilustrativas de ataque (intentos/segundo); varían según hardware y configuración del hash
_ATTACK_SCENARIOS: tuple[tuple[str, float], ...] = (
    ("Online con límite de intentos (~100/hora)", 100.0 / 3600.0),
    ("Online sin límite estricto (~10/s)", 10.0),
    ("Offline — hash lento Argon2id/bcrypt (GPU)", 1e4),
    ("Offline — hash rápido SHA-256/MD5 (rig GPU)", 1e10),
)

_LOG10_OF_2 = math.log10(2.0)


class ScoreCalculator:
    """Calcula entropía efectiva, puntaje consolidado y tiempos estimados de descifrado."""

    def compute_effective_entropy(
        self,
        length: int,
        metrics: Mapping[str, float | int | str | bool],
        findings: Sequence[Finding],
    ) -> float:
        if length <= 0:
            return 0.0

        # Si el futuro verificador HIBP confirma filtración, la resistencia práctica se desploma
        if any(f.check_id == "HIBP_PWNED" for f in findings) or int(metrics.get("hibp_pwned_count", 0)) > 0:
            return 4.0

        theoretical_bits = float(metrics.get("theoretical_entropy_bits", 0.0))
        shannon_efficiency = float(metrics.get("shannon_efficiency", 1.0))

        # 1. Ajuste por baja diversidad de caracteres (evita que "aaaaaaaaaaaaaaa" sume alta entropía)
        if shannon_efficiency < 0.75:
            diversity_factor = max(0.15, shannon_efficiency / 0.75)
            effective_bits = theoretical_bits * diversity_factor
        else:
            effective_bits = theoretical_bits

        # 2. Integración de métricas de checks/patterns.py
        pattern_chars = int(metrics.get("pattern_covered_chars", 0))
        walks = int(metrics.get("keyboard_walks_count", 0))
        sequences = int(metrics.get("sequences_count", 0))
        repetitions = int(metrics.get("repetitions_count", 0))
        dates = int(metrics.get("dates_count", 0))
        has_leetspeak = bool(metrics.get("has_leetspeak", False))

        if pattern_chars > 0 and length > 0:
            bits_per_char = effective_bits / length
            replaced_bits = bits_per_char * min(pattern_chars, length)
            # Cada recorrido de teclado o secuencia aporta solo unos pocos bits reales (inicio + dirección)
            residual_bits = min(replaced_bits, (walks + sequences) * 3.5)
            effective_bits = effective_bits - replaced_bits + residual_bits

        effective_bits -= repetitions * 6.0
        effective_bits -= dates * 8.0
        if has_leetspeak:
            effective_bits -= 4.0

        # 3. Integración de métricas de checks/dictionary.py
        dict_count = int(metrics.get("dictionary_matches_count", 0))
        dict_coverage = float(metrics.get("dictionary_coverage_ratio", 0.0))
        is_passphrase = bool(metrics.get("is_passphrase_candidate", False))
        context_matches = int(metrics.get("context_matches_count", 0))

        if dict_count > 0:
            if is_passphrase:
                # Modelo conservador tipo Diceware/wordlist para frases de 4+ palabras
                uncovered_chars = max(0, round(length * (1.0 - dict_coverage)))
                passphrase_estimate = (dict_count * 12.0) + (uncovered_chars * 2.0)
                effective_bits = min(effective_bits, passphrase_estimate)
            else:
                covered_bits = effective_bits * min(1.0, dict_coverage)
                # Palabras frecuentes aportan típicamente entre 8 y 10 bits frente a diccionarios de ataque
                residual_word_bits = min(covered_bits, dict_count * 9.0)
                effective_bits = effective_bits - covered_bits + residual_word_bits

        if context_matches > 0:
            effective_bits = (effective_bits * 0.45) - (context_matches * 10.0)

        return round(max(0.0, effective_bits), 2)

    def compute_score(
        self,
        entropy_bits: float,
        findings: Sequence[Finding],
    ) -> tuple[int, StrengthLevel]:
        base_score = self._entropy_to_base_score(entropy_bits)

        # Amortigua las penalizaciones porque la entropía efectiva ya absorbe parte de los patrones
        raw_penalty = sum(f.penalty for f in findings)
        score = round(base_score - (raw_penalty * 0.5))

        if any(f.check_id == "HIBP_PWNED" for f in findings):
            score = min(score, 10)
        elif any(f.severity == Severity.CRITICAL for f in findings):
            score = min(score, 35)

        score = max(0, min(100, score))
        return score, self._score_to_level(score)

    def estimate_crack_times(self, entropy_bits: float) -> list[CrackTimeEstimate]:
        # En promedio se requiere probar la mitad del espacio de búsqueda: 2^(H - 1)
        avg_guesses_log10 = max(0.0, (entropy_bits - 1.0) * _LOG10_OF_2)
        estimates: list[CrackTimeEstimate] = []

        for scenario, rate in _ATTACK_SCENARIOS:
            log10_seconds = avg_guesses_log10 - math.log10(rate)
            estimates.append(
                CrackTimeEstimate(
                    scenario=scenario,
                    guesses_per_second=rate,
                    display_time=self._format_duration(log10_seconds),
                )
            )
        return estimates

    @staticmethod
    def _entropy_to_base_score(entropy_bits: float) -> float:
        if entropy_bits <= 0.0:
            return 0.0
        if entropy_bits >= _ENTROPY_CURVE[-1][0]:
            return _ENTROPY_CURVE[-1][1]

        for (x0, y0), (x1, y1) in zip(_ENTROPY_CURVE, _ENTROPY_CURVE[1:]):
            if x0 <= entropy_bits <= x1:
                ratio = (entropy_bits - x0) / (x1 - x0)
                return y0 + ratio * (y1 - y0)
        return 0.0

    @staticmethod
    def _score_to_level(score: int) -> StrengthLevel:
        if score < 20:
            return StrengthLevel.VERY_WEAK
        if score < 40:
            return StrengthLevel.WEAK
        if score < 65:
            return StrengthLevel.MODERATE
        if score < 85:
            return StrengthLevel.STRONG
        return StrengthLevel.VERY_STRONG

    @staticmethod
    def _format_duration(log10_seconds: float) -> str:
        if log10_seconds < 0.0:
            return "Instantáneo (< 1 segundo)"

        # Evita desbordamiento en contraseñas con entropía muy elevada (> 10.000 años)
        seconds_in_year = 31_557_600.0
        log10_years = log10_seconds - math.log10(seconds_in_year)
        if log10_years >= 6.0:
            return "Millones de años"
        if log10_years >= 4.0:
            return "Más de 100 siglos"

        seconds = 10.0**log10_seconds
        if seconds < 60:
            n = max(1, round(seconds))
            return f"{n} segundo" if n == 1 else f"{n} segundos"
        if seconds < 3600:
            n = round(seconds / 60)
            return f"{n} minuto" if n == 1 else f"{n} minutos"
        if seconds < 86_400:
            n = round(seconds / 3600)
            return f"{n} hora" if n == 1 else f"{n} horas"
        if seconds < 2_592_000:
            n = round(seconds / 86_400)
            return f"{n} día" if n == 1 else f"{n} días"
        if seconds < seconds_in_year:
            n = round(seconds / 2_592_000)
            return f"{n} mes" if n == 1 else f"{n} meses"

        years = round(seconds / seconds_in_year)
        if years >= 100:
            centuries = round(years / 100)
            return f"~{centuries} siglos"
        return f"{years} año" if years == 1 else f"{years} años"
