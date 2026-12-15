from dataclasses import asdict, dataclass, field
from enum import StrEnum


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class StrengthLevel(StrEnum):
    VERY_WEAK = "muy_debil"
    WEAK = "debil"
    MODERATE = "moderada"
    STRONG = "fuerte"
    VERY_STRONG = "muy_fuerte"


@dataclass(frozen=True)
class AnalysisContext:
    """Metadatos opcionales que modifican los criterios de evaluación."""

    mfa_enabled: bool = False
    offline_mode: bool = False
    user_inputs: tuple[str, ...] = ()  # ej. usuario, correo, nombre de empresa


@dataclass(frozen=True)
class Finding:
    """Hallazgo individual producido por un verificador."""

    check_id: str
    severity: Severity
    message: str
    recommendation: str
    penalty: int = 0  # Puntos a descontar del puntaje base (0-100)


@dataclass(frozen=True)
class CheckResult:
    """Salida normalizada de cada módulo de análisis."""

    check_name: str
    findings: list[Finding] = field(default_factory=list)
    metrics: dict[str, float | int | str | bool] = field(default_factory=dict)
    skipped: bool = False
    skip_reason: str | None = None


@dataclass(frozen=True)
class CrackTimeEstimate:
    """Tiempo estimado bajo distintos modelos de ataque."""

    scenario: str
    guesses_per_second: float
    display_time: str


@dataclass(frozen=True)
class AnalysisReport:
    """Reporte consolidado listo para CLI, JSON o API."""

    length: int
    score: int  # 0 a 100
    strength: StrengthLevel
    effective_entropy_bits: float
    findings: list[Finding]
    crack_times: list[CrackTimeEstimate]
    metrics: dict[str, float | int | str | bool]
    skipped_checks: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)
