from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable
from pathlib import Path

from pwd_audit.core.base import PasswordCheck
from pwd_audit.models import AnalysisContext, CheckResult, Finding, Severity

_LEET_PRIMARY = str.maketrans("0134578@$!+", "oieastabait")
_LEET_ALT_L = str.maketrans("0134578@$!+", "oleastabait")
_TRIPLE_CHAR_RE = re.compile(r"(.)\1{2,}")
_CONTEXT_SPLIT_RE = re.compile(r"[^a-z0-9]+")

# Dominios o fragmentos genéricos que conviene ignorar al trocear un correo electrónico
_GENERIC_CONTEXT_TOKENS: frozenset[str] = frozenset(
    {"com", "net", "org", "edu", "gov", "gmail", "hotmail", "outlook", "yahoo", "icloud", "mail"}
)

# Vocabulario base de arranque (ES/EN); se recomienda ampliarlo cargando archivos .txt externos
DEFAULT_WORDLIST: frozenset[str] = frozenset(
    {
        # Español frecuente en contraseñas
        "contrasena", "clave", "acceso", "usuario", "administrador", "secreto",
        "teamo", "amor", "familia", "amigos", "estrella", "princesa", "campeon",
        "colombia", "mexico", "espana", "argentina", "futbol", "musica", "verano",
        "invierno", "otono", "primavera", "lunes", "viernes", "domingo", "enero",
        "diciembre", "sistema", "seguridad", "prueba", "temporal", "bienvenido",
        "hola", "mundo", "trabajo", "oficina", "proyecto", "universidad",
        # Inglés frecuente en contraseñas
        "password", "admin", "welcome", "login", "secret", "master", "shadow",
        "dragon", "monkey", "football", "baseball", "superman", "sunshine",
        "princess", "flower", "summer", "winter", "spring", "autumn", "coffee",
        "chocolate", "freedom", "security", "system", "qwerty", "letmein",
        "trustno", "iloveyou", "starwars", "computer", "network", "server",
    }
)


def normalize_base(text: str) -> str:
    """Convierte a minúsculas y remueve tildes/diacríticos (ej. 'ñ' -> 'n', 'é' -> 'e')."""
    decomposed = unicodedata.normalize("NFD", text.lower())
    return "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")


def generate_deleet_variants(text: str) -> list[str]:
    """Genera variantes normalizadas sin l33tspeak ni estiramientos de caracteres."""
    base = normalize_base(text)
    variants: list[str] = [base.translate(_LEET_PRIMARY)]

    if "1" in base:
        variants.append(base.translate(_LEET_ALT_L))

    collapsed = [_TRIPLE_CHAR_RE.sub(r"\1", v) for v in variants]
    unique: list[str] = []
    for item in (*variants, *collapsed):
        if item not in unique:
            unique.append(item)
    return unique


def load_wordlist_files(paths: Iterable[Path]) -> set[str]:
    """Carga diccionarios externos (.txt, una palabra por línea) normalizados."""
    words: set[str] = set()
    for path in paths:
        if not path.is_file():
            continue
        with path.open("r", encoding="utf-8", errors="ignore") as handle:
            for line in handle:
                token = normalize_base(line.strip())
                if len(token) >= 4 and token.isalpha():
                    words.add(token)
    return words


class DictionaryAndContextCheck(PasswordCheck):
    name = "dictionary_and_context"
    description = "Detecta palabras comunes (ES/EN), variantes en l33tspeak y datos personales de contexto."
    requires_network = False

    def __init__(
        self,
        wordlist_paths: Iterable[Path] | None = None,
        extra_words: Iterable[str] | None = None,
        min_word_length: int = 4,
    ) -> None:
        words: set[str] = set(DEFAULT_WORDLIST)
        if wordlist_paths:
            words.update(load_wordlist_files(wordlist_paths))
        if extra_words:
            words.update(
                normalize_base(w.strip())
                for w in extra_words
                if len(w.strip()) >= min_word_length
            )

        self._words: frozenset[str] = frozenset(words)
        self._min_word_length = min_word_length
        self._max_word_length = max((len(w) for w in self._words), default=24)

    def evaluate(self, password: str, context: AnalysisContext) -> CheckResult:
        findings: list[Finding] = []
        variants = generate_deleet_variants(password)

        # 1. Verificación de contexto del usuario (prioridad máxima frente a ataques dirigidos)
        context_tokens = self._extract_context_tokens(context.user_inputs)
        matched_context = self._match_context_tokens(variants, context_tokens)

        if matched_context:
            samples = ", ".join(f"'{t}'" for t in matched_context[:3])
            max_ctx_len = max(len(t) for t in matched_context)
            ctx_ratio = max_ctx_len / max(len(password), 1)
            findings.append(
                Finding(
                    check_id="CONTEXT_USER_DATA",
                    severity=Severity.CRITICAL if ctx_ratio >= 0.5 else Severity.HIGH,
                    message=f"Contiene datos vinculados al contexto proporcionado ({samples}).",
                    recommendation="Nunca incluyas tu usuario, nombre, correo o empresa en la contraseña; son el primer objetivo en ataques dirigidos.",
                    penalty=40 if ctx_ratio >= 0.5 else 30,
                )
            )

        # 2. Verificación de diccionario (ES/EN) sobre variantes normalizadas y en reversa
        dict_matches = self._find_best_dictionary_matches(variants)
        matched_words = [word for _, _, word in dict_matches]
        covered_chars = sum(end - start for start, end, _ in dict_matches)
        coverage_ratio = covered_chars / max(len(password), 1)

        is_passphrase = (
            len(set(matched_words)) >= 4
            and len(password) >= 16
            and not matched_context
            and all((e - s) / len(password) < 0.45 for s, e, _ in dict_matches)
        )

        if matched_words and is_passphrase:
            findings.append(
                Finding(
                    check_id="DICT_PASSPHRASE_DETECTED",
                    severity=Severity.INFO,
                    message="Estructura compatible con una frase de paso de múltiples palabras.",
                    recommendation="Asegúrate de que las palabras sean elegidas al azar y no formen una cita o refrán conocido.",
                    penalty=0,
                )
            )
        elif matched_words:
            samples = ", ".join(f"'{w}'" for w in dict.fromkeys(matched_words))
            if coverage_ratio >= 0.80 and len(password) < 12:
                severity, penalty = Severity.CRITICAL, 35
            elif coverage_ratio >= 0.55:
                severity, penalty = Severity.HIGH, 25
            else:
                severity, penalty = Severity.MEDIUM, 15

            findings.append(
                Finding(
                    check_id="DICT_COMMON_WORD",
                    severity=severity,
                    message=f"Se detectaron palabras frecuentes de diccionario ({samples}).",
                    recommendation="Evita usar una sola palabra común acompañada de pocos números o símbolos; usa al menos 4 palabras aleatorias o un gestor de contraseñas.",
                    penalty=penalty,
                )
            )

        return CheckResult(
            check_name=self.name,
            findings=findings,
            metrics={
                "context_matches_count": len(matched_context),
                "dictionary_matches_count": len(matched_words),
                "dictionary_coverage_ratio": round(coverage_ratio, 2),
                "is_passphrase_candidate": is_passphrase,
            },
        )

    def _extract_context_tokens(self, user_inputs: tuple[str, ...]) -> set[str]:
        tokens: set[str] = set()
        for raw in user_inputs:
            normalized = normalize_base(raw)
            for piece in _CONTEXT_SPLIT_RE.split(normalized):
                if len(piece) >= 3 and piece not in _GENERIC_CONTEXT_TOKENS:
                    tokens.add(piece)
        return tokens

    def _match_context_tokens(
        self,
        variants: list[str],
        context_tokens: set[str],
    ) -> list[str]:
        if not context_tokens:
            return []

        found: list[str] = []
        reversed_variants = [v[::-1] for v in variants]
        for token in sorted(context_tokens, key=len, reverse=True):
            if any(token in v for v in variants) or (
                len(token) >= 4 and any(token in rv for rv in reversed_variants)
            ):
                found.append(token)
        return found

    def _find_best_dictionary_matches(
        self,
        variants: list[str],
    ) -> list[tuple[int, int, str]]:
        """Escanea subcadenas en O(L^2) y conserva las coincidencias más largas sin solapamiento."""
        best_matches: list[tuple[int, int, str]] = []
        best_coverage = -1

        for variant in variants:
            candidates: list[tuple[int, int, str]] = []
            length = len(variant)

            for start in range(length):
                max_end = min(length, start + self._max_word_length)
                for end in range(start + self._min_word_length, max_end + 1):
                    sub = variant[start:end]
                    if sub in self._words:
                        candidates.append((start, end, sub))
                    elif len(sub) >= 5 and sub[::-1] in self._words:
                        candidates.append((start, end, f"{sub[::-1]} (invertida)"))

            selected = self._select_non_overlapping(candidates)
            coverage = sum(e - s for s, e, _ in selected)
            if coverage > best_coverage:
                best_coverage = coverage
                best_matches = selected

        return best_matches

    @staticmethod
    def _select_non_overlapping(
        candidates: list[tuple[int, int, str]],
    ) -> list[tuple[int, int, str]]:
        # Prioriza coincidencias más largas para que 'contrasena' prevalezca sobre subpalabras internas
        ordered = sorted(candidates, key=lambda item: (item[1] - item[0], -item[0]), reverse=True)
        selected: list[tuple[int, int, str]] = []
        occupied: set[int] = set()

        for start, end, word in ordered:
            span_indices = range(start, end)
            if any(idx in occupied for idx in span_indices):
                continue
            occupied.update(span_indices)
            selected.append((start, end, word))

        selected.sort(key=lambda item: item[0])
        return selected
