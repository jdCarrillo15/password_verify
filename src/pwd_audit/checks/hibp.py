from __future__ import annotations

import hashlib

import httpx

from pwd_audit.core.base import PasswordCheck
from pwd_audit.models import AnalysisContext, CheckResult, Finding, Severity

HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{prefix}"
DEFAULT_TIMEOUT_SECONDS = 5.0
DEFAULT_USER_AGENT = "pwd-audit/0.1.0"


class HibpBreachCheck(PasswordCheck):
    name = "hibp_pwned_passwords"
    description = "Consulta filtraciones conocidas en Have I Been Pwned usando SHA-1 y k-anonimato."
    requires_network = True

    def __init__(
        self,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        use_padding: bool = True,
        user_agent: str = DEFAULT_USER_AGENT,
        client: httpx.Client | None = None,
    ) -> None:
        self._timeout = timeout
        self._use_padding = use_padding
        self._user_agent = user_agent
        # Permite inyectar un cliente propio (ej. httpx.MockTransport en tests o pool compartido)
        self._external_client = client

    def evaluate(self, password: str, context: AnalysisContext) -> CheckResult:
        # Defensa adicional por si el verificador se invoca fuera de PasswordAnalyzer
        if context.offline_mode:
            return CheckResult(
                check_name=self.name,
                skipped=True,
                skip_reason="Omitido por modo offline",
            )

        # El protocolo k-anonimato de HIBP exige SHA-1 en mayúsculas (no se usa para almacenamiento)
        sha1_hex = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()  # noqa: S324
        prefix, suffix = sha1_hex[:5], sha1_hex[5:]

        try:
            response_body = self._fetch_range(prefix)
        except httpx.TimeoutException:
            return CheckResult(
                check_name=self.name,
                skipped=True,
                skip_reason=f"Tiempo de espera agotado ({self._timeout:g}s) al consultar HIBP",
            )
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code
            reason = (
                "Límite de peticiones alcanzado en HIBP (HTTP 429)"
                if status == 429
                else f"Error HTTP {status} al consultar HIBP"
            )
            return CheckResult(
                check_name=self.name,
                skipped=True,
                skip_reason=reason,
            )
        except httpx.RequestError:
            return CheckResult(
                check_name=self.name,
                skipped=True,
                skip_reason="No fue posible conectar con el servicio HIBP (error de red o DNS)",
            )

        pwned_count = self._parse_pwned_count(response_body, suffix)
        findings: list[Finding] = []

        # Con Add-Padding activo, HIBP inyecta sufijos falsos con conteo 0 que deben ignorarse
        if pwned_count > 0:
            formatted_count = f"{pwned_count:,}".replace(",", ".")
            findings.append(
                Finding(
                    check_id="HIBP_PWNED",
                    severity=Severity.CRITICAL,
                    message=f"Contraseña expuesta en brechas de datos conocidas ({formatted_count} apariciones en HIBP).",
                    recommendation="No utilices esta contraseña en ninguna cuenta; los atacantes prueban listas filtradas antes que fuerza bruta.",
                    penalty=85,
                )
            )

        return CheckResult(
            check_name=self.name,
            findings=findings,
            metrics={
                "hibp_checked": True,
                "hibp_pwned_count": pwned_count,
                "hibp_padding_enabled": self._use_padding,
            },
        )

    def _build_headers(self) -> dict[str, str]:
        headers = {"User-Agent": self._user_agent}
        if self._use_padding:
            headers["Add-Padding"] = "true"
        return headers

    def _fetch_range(self, prefix: str) -> str:
        url = HIBP_RANGE_URL.format(prefix=prefix)
        headers = self._build_headers()

        if self._external_client is not None:
            response = self._external_client.get(url, headers=headers, timeout=self._timeout)
            response.raise_for_status()
            return response.text

        with httpx.Client(timeout=self._timeout, follow_redirects=False) as client:
            response = client.get(url, headers=headers)
            response.raise_for_status()
            return response.text

    @staticmethod
    def _parse_pwned_count(response_body: str, target_suffix: str) -> int:
        for line in response_body.splitlines():
            if ":" not in line:
                continue
            line_suffix, raw_count = line.split(":", maxsplit=1)
            if line_suffix.strip().upper() == target_suffix:
                try:
                    return int(raw_count.strip())
                except ValueError:
                    return 0
        return 0
