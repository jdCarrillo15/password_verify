from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from pwd_audit.models import AnalysisReport, Severity, StrengthLevel

STRENGTH_STYLE = {
    StrengthLevel.VERY_WEAK: ("red", "Muy débil"),
    StrengthLevel.WEAK: ("dark_orange", "Débil"),
    StrengthLevel.MODERATE: ("yellow", "Moderada"),
    StrengthLevel.STRONG: ("green", "Fuerte"),
    StrengthLevel.VERY_STRONG: ("bright_green", "Muy fuerte"),
}

SEVERITY_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


class RichReportRenderer:
    def __init__(self, console: Console | None = None) -> None:
        self.console = console or Console()

    def render(self, report: AnalysisReport) -> None:
        color, label = STRENGTH_STYLE[report.strength]
        filled = round(report.score / 5)
        bar = f"[{color}]{'█' * filled}[/{color}][dim]{'░' * (20 - filled)}[/dim]"

        summary = (
            f"Nivel: [bold {color}]{label}[/bold {color}] ({report.score}/100)\n"
            f"Medidor: {bar}\n"
            f"Longitud: {report.length} caracteres  |  "
            f"Entropía efectiva: {report.effective_entropy_bits} bits"
        )
        self.console.print(Panel(summary, title="Resultado del análisis", border_style=color))

        if report.crack_times:
            times_table = Table(title="Tiempos estimados de descifrado", show_lines=False)
            times_table.add_column("Escenario de ataque", style="bold")
            times_table.add_column("Tiempo estimado", justify="right")
            for est in report.crack_times:
                times_table.add_row(est.scenario, est.display_time)
            self.console.print(times_table)

        if report.findings:
            findings_table = Table(title="Hallazgos y recomendaciones", show_lines=True)
            findings_table.add_column("Severidad", width=11)
            findings_table.add_column("Detalle")
            findings_table.add_column("Recomendación")
            for f in report.findings:
                badge = Text(f.severity.upper(), style=SEVERITY_STYLE[f.severity])
                findings_table.add_row(badge, f.message, f.recommendation)
            self.console.print(findings_table)
        else:
            self.console.print("[green]No se detectaron debilidades conocidas.[/green]")

        for name, reason in report.skipped_checks.items():
            self.console.print(f"[dim]Nota: verificador '{name}' omitido ({reason}).[/dim]")
