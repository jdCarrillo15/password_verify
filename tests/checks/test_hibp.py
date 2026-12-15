import hashlib

import httpx

from pwd_audit.checks.hibp import HibpBreachCheck
from pwd_audit.models import AnalysisContext, Severity


def _sha1_parts(password: str) -> tuple[str, str]:
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    return digest[:5], digest[5:]


def test_hibp_detects_pwned_password_and_uses_k_anonymity() -> None:
    prefix, suffix = _sha1_parts("password")
    captured_request: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_request.append(request)
        body = f"00000000000000000000000000000000000:5\r\n{suffix}:123456\r\n"
        return httpx.Response(200, text=body)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    result = HibpBreachCheck(client=client).evaluate("password", AnalysisContext())

    assert len(captured_request) == 1
    assert str(captured_request[0].url).endswith(f"/range/{prefix}")
    assert suffix not in str(captured_request[0].url)
    assert captured_request[0].headers.get("Add-Padding") == "true"

    assert len(result.findings) == 1
    assert result.findings[0].check_id == "HIBP_PWNED"
    assert result.findings[0].severity == Severity.CRITICAL
    assert result.metrics["hibp_pwned_count"] == 123456


def test_hibp_ignores_zero_count_padding_entries() -> None:
    _, suffix = _sha1_parts("ClaveUnicaNoFiltrada!99")

    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=f"{suffix}:0\r\n")

    client = httpx.Client(transport=httpx.MockTransport(handler))
    result = HibpBreachCheck(client=client).evaluate(
        "ClaveUnicaNoFiltrada!99",
        AnalysisContext(),
    )

    assert result.skipped is False
    assert result.findings == []
    assert result.metrics["hibp_pwned_count"] == 0


def test_hibp_skips_gracefully_on_timeout_and_rate_limit() -> None:
    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timeout", request=request)

    timeout_client = httpx.Client(transport=httpx.MockTransport(timeout_handler))
    timeout_res = HibpBreachCheck(client=timeout_client).evaluate("test", AnalysisContext())
    assert timeout_res.skipped is True
    assert "Tiempo de espera" in (timeout_res.skip_reason or "")

    rate_client = httpx.Client(
        transport=httpx.MockTransport(lambda _: httpx.Response(429))
    )
    rate_res = HibpBreachCheck(client=rate_client).evaluate("test", AnalysisContext())
    assert rate_res.skipped is True
    assert "429" in (rate_res.skip_reason or "")


def test_hibp_skips_without_network_call_in_offline_mode() -> None:
    def fail_if_called(_: httpx.Request) -> httpx.Response:
        raise AssertionError("No debería realizar llamadas HTTP en modo offline")

    client = httpx.Client(transport=httpx.MockTransport(fail_if_called))
    result = HibpBreachCheck(client=client).evaluate(
        "password",
        AnalysisContext(offline_mode=True),
    )

    assert result.skipped is True
