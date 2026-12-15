from abc import ABC, abstractmethod

from pwd_audit.models import AnalysisContext, CheckResult


class PasswordCheck(ABC):
    """Interfaz base para todos los módulos de análisis."""

    name: str
    description: str
    requires_network: bool = False

    @abstractmethod
    def evaluate(self, password: str, context: AnalysisContext) -> CheckResult:
        """Evalúa la contraseña y retorna hallazgos y métricas sin mutar estado."""
        raise NotImplementedError
