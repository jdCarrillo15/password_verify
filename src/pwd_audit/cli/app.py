import json
import sys
from typing import Annotated

import typer
from rich.console import Console

from pwd_audit.checks import get_default_checks
from pwd_audit.cli.renderer import RichReportRenderer
from pwd_audit.core.engine import PasswordAnalyzer
from pwd_audit.models import AnalysisContext

app = typer.Typer(
    help="Analizador modular de robustez de contraseñas basado en estándares y ataques conocidos.",
    no_args_is_help=False,
)
err_console = Console(stderr=True)


def _read_password_securely() -> str:
    if not sys.stdin.isatty():
        return sys.stdin.readline().rstrip("\r\n")
    return typer.prompt("Contraseña a analizar", hide_input=True)


@app.command()
def check(
    mfa: Annotated[
        bool,
        typer.Option("--mfa", help="Indica si la cuenta usa autenticación multifactor."),
    ] = False,
    offline: Annotated[
        bool,
        typer.Option("--offline", help="Omite verificadores que requieren red (ej. HIBP)."),
    ] = False,
    context: Annotated[
        list[str] | None,
        typer.Option("--context", "-c", help="Datos relacionados (usuario, correo, empresa). Repetible."),
    ] = None,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Imprime el reporte crudo en JSON para scripts."),
    ] = False,
) -> None:
    """Evalúa una contraseña de forma interactiva (entrada oculta) o vía stdin."""
    password = _read_password_securely()
    if not password:
        err_console.print("[red]Error:[/red] La contraseña no puede estar vacía.")
        raise typer.Exit(code=1)

    ctx = AnalysisContext(
        mfa_enabled=mfa,
        offline_mode=offline,
        user_inputs=tuple(context or ()),
    )

    analyzer = PasswordAnalyzer(checks=get_default_checks())
    report = analyzer.analyze(password, context=ctx)

    if as_json:
        typer.echo(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        RichReportRenderer().render(report)
