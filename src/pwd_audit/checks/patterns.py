from __future__ import annotations

import re

from pwd_audit.core.base import PasswordCheck
from pwd_audit.models import AnalysisContext, CheckResult, Finding, Severity

# Distribución QWERTY con fila numérica y 'ñ' (compatible con teclados ES/LatAm y US)
_KEYBOARD_ROWS: tuple[str, ...] = (
    "1234567890",
    "qwertyuiop",
    "asdfghjklñ",
    "zxcvbnm,.-",
)

_KEY_COORDS: dict[str, tuple[int, int]] = {
    char: (row_idx, col_idx)
    for row_idx, row in enumerate(_KEYBOARD_ROWS)
    for col_idx, char in enumerate(row)
}

# Mapeo habitual de fila numérica con Shift (cubre símbolos comunes en US y ES/LatAm)
_SHIFT_TO_BASE: dict[str, str] = {
    "!": "1",
    "@": "2",
    '"': "2",
    "#": "3",
    "$": "4",
    "%": "5",
    "^": "6",
    "&": "7",
    "/": "7",
    "*": "8",
    "(": "9",
    ")": "0",
    "=": "0",
}

# Repeticiones: 3+ veces el mismo carácter, bloque de 3+ chars repetido, o par repetido 3+ veces
_CHAR_REPEAT_RE = re.compile(r"(.)\1{2,}")
_CHUNK_REPEAT_RE = re.compile(r"(.{3,})\1+|(.{2})\2{2,}")

# Fechas con separador (DD/MM/YYYY, YYYY-MM-DD, DD.MM.YY) y compactas de 8 dígitos
_FULL_DATE_RE = re.compile(
    r"(?<!\d)(?:"
    r"(?:0?[1-9]|[12]\d|3[01])[-/._](?:0?[1-9]|1[0-2])[-/._](?:19\d{2}|20[0-3]\d|\d{2})"
    r"|(?:19\d{2}|20[0-3]\d)[-/._](?:0?[1-9]|1[0-2])[-/._](?:0?[1-9]|[12]\d|3[01])"
    r"|(?:19\d{2}|20[0-3]\d)(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])"
    r"|(?:(?:0[1-9]|[12]\d|3[01])(?:0[1-9]|1[0-2])|(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01]))(?:19\d{2}|20[0-3]\d)"
    r")(?!\d)"
)
_YEAR_RE = re.compile(r"(?<!\d)(?:19[4-9]\d|20[0-3]\d)(?!\d)")

# L33tspeak embebido entre letras o prefijo típico (@dmin, $ecret) para evitar falsos positivos en sufijos (Clave123!)
_EMBEDDED_LEET_RE = re.compile(
    r"(?<=[A-Za-z])[0134578@$!+]+(?=[A-Za-z])|(?<![A-Za-z])[@$](?=[A-Za-z]{2,})"
)


def _are_keys_adjacent(p1: tuple[int, int], p2: tuple[int, int]) -> bool:
    """Evalúa adyacencia física respetando el escalonamiento estándar del teclado QWERTY."""
    dr = p2[0] - p1[0]
    dc = p2[1] - p1[1]
    if dr == 0:
        return abs(dc) == 1
    if dr == 1:
        return dc in (-1, 0)
    if dr == -1:
        return dc in (0, 1)
    return False


def _is_monotonic_line(coords: list[tuple[int, int]]) -> bool:
    if len(coords) < 3:
        return False
    deltas = {
        (coords[i + 1][0] - coords[i][0], coords[i + 1][1] - coords[i][1])
        for i in range(len(coords) - 1)
    }
    return len(deltas) == 1


class PatternCheck(PasswordCheck):
    name = "structural_patterns"
    description = "Detecta recorridos de teclado, secuencias, repeticiones, fechas y l33tspeak."
    requires_network = False

    def evaluate(self, password: str, context: AnalysisContext) -> CheckResult:
        findings: list[Finding] = []

        walk_spans = self._find_keyboard_walks(password)
        seq_spans = self._find_sequences(password, exclude_spans=walk_spans)
        repeats = self._find_repetitions(password)
        full_dates, years = self._find_dates(password)
        leet_hits = _EMBEDDED_LEET_RE.findall(password)

        if walk_spans:
            samples = ", ".join(f"'{password[s:e]}'" for s, e in walk_spans[:3])
            findings.append(
                Finding(
                    check_id="PATTERN_KEYBOARD_WALK",
                    severity=Severity.HIGH,
                    message=f"Contiene recorridos de teclado predecibles ({samples}).",
                    recommendation="Evita teclas adyacentes en filas, columnas o diagonales; las herramientas de crackeo prueban estos patrones primero.",
                    penalty=min(25, 15 * len(walk_spans)),
                )
            )

        if seq_spans:
            samples = ", ".join(f"'{password[s:e]}'" for s, e in seq_spans[:3])
            findings.append(
                Finding(
                    check_id="PATTERN_SEQUENCE",
                    severity=Severity.MEDIUM,
                    message=f"Contiene secuencias alfabéticas o numéricas ({samples}).",
                    recommendation="Reemplaza series consecutivas (como 'abcd' o '9876') por caracteres sin orden predecible.",
                    penalty=min(20, 12 * len(seq_spans)),
                )
            )

        if repeats:
            samples = ", ".join(f"'{r}'" for r in repeats[:3])
            findings.append(
                Finding(
                    check_id="PATTERN_REPETITION",
                    severity=Severity.MEDIUM,
                    message=f"Presenta caracteres o bloques repetidos ({samples}).",
                    recommendation="Evita repetir el mismo carácter o segmento varias veces para alargar artificialmente la clave.",
                    penalty=min(20, 10 * len(repeats)),
                )
            )

        if full_dates:
            samples = ", ".join(f"'{d}'" for d in full_dates[:2])
            findings.append(
                Finding(
                    check_id="PATTERN_FULL_DATE",
                    severity=Severity.HIGH,
                    message=f"Incluye un patrón con formato de fecha ({samples}).",
                    recommendation="No utilices cumpleaños, aniversarios ni fechas recientes como parte de tus contraseñas.",
                    penalty=20,
                )
            )
        elif years:
            samples = ", ".join(f"'{y}'" for y in years[:2])
            findings.append(
                Finding(
                    check_id="PATTERN_YEAR",
                    severity=Severity.LOW,
                    message=f"Incluye un año probable ({samples}).",
                    recommendation="Agregar un año al final o inicio aporta muy poca resistencia frente a ataques con reglas automatizadas.",
                    penalty=10,
                )
            )

        if leet_hits:
            findings.append(
                Finding(
                    check_id="PATTERN_LEETSPEAK",
                    severity=Severity.LOW,
                    message="Usa sustituciones predecibles tipo l33tspeak (ej. '@' por 'a', '0' por 'o', '3' por 'e').",
                    recommendation="No confíes en sustituir letras por símbolos para fortalecer una palabra corta; prioriza mayor longitud real.",
                    penalty=8,
                )
            )

        # Métricas útiles para que core/scoring.py o checks/entropy.py descuenten entropía
        pattern_chars = sum(e - s for s, e in (*walk_spans, *seq_spans))
        return CheckResult(
            check_name=self.name,
            findings=findings,
            metrics={
                "keyboard_walks_count": len(walk_spans),
                "sequences_count": len(seq_spans),
                "repetitions_count": len(repeats),
                "dates_count": len(full_dates) + len(years),
                "has_leetspeak": bool(leet_hits),
                "pattern_covered_chars": min(len(password), pattern_chars),
            },
        )

    def _find_keyboard_walks(self, password: str) -> list[tuple[int, int]]:
        norm = [_SHIFT_TO_BASE.get(ch.lower(), ch.lower()) for ch in password]
        runs: list[tuple[int, int, str, bool]] = []

        i = 0
        n = len(norm)
        while i < n:
            if norm[i] not in _KEY_COORDS:
                i += 1
                continue

            j = i + 1
            coords = [_KEY_COORDS[norm[i]]]
            while (
                j < n
                and norm[j] in _KEY_COORDS
                and _are_keys_adjacent(coords[-1], _KEY_COORDS[norm[j]])
            ):
                coords.append(_KEY_COORDS[norm[j]])
                j += 1

            if j - i >= 3:
                runs.append((i, j, "".join(norm[i:j]), _is_monotonic_line(coords)))
            i = j

        # Acepta recorridos de al menos 4 teclas distintas o bloques lineales de 3 teclas encadenados (ej. qazwsx, qweasd)
        walks: list[tuple[int, int]] = []
        idx = 0
        while idx < len(runs):
            start, end, chars, is_mono = runs[idx]
            if is_mono:
                chain_end = idx
                while (
                    chain_end + 1 < len(runs)
                    and runs[chain_end + 1][3]
                    and runs[chain_end + 1][0] == end
                ):
                    chain_end += 1
                    end = runs[chain_end][1]
                    chars += runs[chain_end][2]
                if chain_end > idx or (end - start >= 4 and len(set(chars)) >= 4):
                    walks.append((start, end))
                idx = chain_end + 1
            else:
                if end - start >= 4 and len(set(chars)) >= 4:
                    walks.append((start, end))
                idx += 1

        return walks

    def _find_sequences(
        self,
        password: str,
        exclude_spans: list[tuple[int, int]],
    ) -> list[tuple[int, int]]:
        lower = password.lower()
        spans: list[tuple[int, int]] = []
        n = len(lower)
        i = 0

        while i < n - 3:
            if not (lower[i].isascii() and lower[i].isalnum()):
                i += 1
                continue

            step = ord(lower[i + 1]) - ord(lower[i])
            if step not in (-1, 1):
                i += 1
                continue

            j = i + 1
            while (
                j + 1 < n
                and lower[j + 1].isascii()
                and lower[j + 1].isalnum()
                and (lower[j + 1].isalpha() == lower[i].isalpha())
                and ord(lower[j + 1]) - ord(lower[j]) == step
            ):
                j += 1

            length = j - i + 1
            if length >= 4:
                span = (i, j + 1)
                if not any(es <= span[0] and span[1] <= ee for es, ee in exclude_spans):
                    spans.append(span)
                i = j + 1
            else:
                i += 1

        return spans

    def _find_repetitions(self, password: str) -> list[str]:
        found: list[str] = []
        for match in _CHAR_REPEAT_RE.finditer(password):
            found.append(match.group(0))
        for match in _CHUNK_REPEAT_RE.finditer(password):
            token = match.group(0)
            if token not in found:
                found.append(token)
        return found

    def _find_dates(self, password: str) -> tuple[list[str], list[str]]:
        full_matches = list(_FULL_DATE_RE.finditer(password))
        full_spans = [m.span() for m in full_matches]
        full_dates = [m.group(0) for m in full_matches]

        years = [
            m.group(0)
            for m in _YEAR_RE.finditer(password)
            if not any(s <= m.start() and m.end() <= e for s, e in full_spans)
        ]
        return full_dates, years
