"""CLI de JLScan: `scan`, `categories` y `version`.

`scan` ejecuta el pipeline completo (T6.5); `categories` lista el catálogo.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from jlscan import __version__
from jlscan.catalog.loader import load_catalog

app = typer.Typer(
    help="JLScan: posibles vulnerabilidades en microservicios (OWASP 2025 / API 2023).",
    no_args_is_help=True,
)

VALID_STANDARDS = ("owasp2025", "api2023")
VALID_FORMATS = ("json", "html")


def _parse_csv_option(value: str, valid: tuple[str, ...], option: str) -> list[str]:
    """Parsea una lista separada por comas y valida cada elemento contra `valid`."""
    items = [item.strip().lower() for item in value.split(",") if item.strip()]
    if not items:
        raise typer.BadParameter(f"{option} no puede estar vacío.")
    invalid = [item for item in items if item not in valid]
    if invalid:
        raise typer.BadParameter(
            f"valores no soportados en {option}: {', '.join(invalid)}. Válidos: {', '.join(valid)}."
        )
    return list(dict.fromkeys(items))


def _standards_callback(value: str) -> str:
    _parse_csv_option(value, VALID_STANDARDS, "--standards")
    return value


def _format_callback(value: str) -> str:
    _parse_csv_option(value, VALID_FORMATS, "--format")
    return value


@app.callback()
def main() -> None:
    """Punto de entrada de JLScan."""


@app.command()
def version() -> None:
    """Muestra la versión de la herramienta."""
    typer.echo(f"jlscan {__version__}")


@app.command()
def scan(
    path: Annotated[
        Path,
        typer.Argument(
            help="Directorio raíz del proyecto de microservicios.",
            exists=True,
            file_okay=False,
            dir_okay=True,
            readable=True,
            resolve_path=True,
        ),
    ] = Path("."),
    standards: Annotated[
        str,
        typer.Option(
            "--standards",
            callback=_standards_callback,
            help="Estándares separados por coma: owasp2025, api2023.",
        ),
    ] = "owasp2025,api2023",
    format: Annotated[  # noqa: A002 - nombre de la opción pública `--format`
        str,
        typer.Option(
            "--format",
            callback=_format_callback,
            help="Formatos de reporte separados por coma: json, html.",
        ),
    ] = "json,html",
    output: Annotated[
        Path,
        typer.Option("--output", help="Directorio donde se escriben los reportes."),
    ] = Path("./reportes"),
    explain: Annotated[
        bool,
        typer.Option("--explain", help="Añade explicaciones LIME a los hallazgos (más lento)."),
    ] = False,
    max_explain: Annotated[
        int,
        typer.Option("--max-explain", min=1, help="Máximo de hallazgos a explicar con --explain."),
    ] = 10,
    threshold: Annotated[
        float | None,
        typer.Option(
            "--threshold",
            min=0.0,
            max=1.0,
            help="Confianza mínima (0-1) para reportar; solo puede endurecer el umbral del modelo.",
        ),
    ] = None,
    include_tests: Annotated[
        bool,
        typer.Option("--include-tests", help="Incluye directorios y archivos de pruebas."),
    ] = False,
    quiet: Annotated[
        bool,
        typer.Option("--quiet", help="Imprime solo el resumen (sin bloque por hallazgo)."),
    ] = False,
) -> None:
    """Escanea un proyecto de microservicios y reporta posibles vulnerabilidades."""
    standards_list = _parse_csv_option(standards, VALID_STANDARDS, "--standards")
    formats_list = _parse_csv_option(format, VALID_FORMATS, "--format")
    err = Console(stderr=True)

    # Imports tardíos: `jlscan version`/`--help` no cargan scikit-learn.
    from jlscan.explain.findings import add_lime_tokens
    from jlscan.model.bundle import BUNDLE_NAME, MODELS_DIR, load_bundle
    from jlscan.report.console import render_console
    from jlscan.report.html_report import write_html
    from jlscan.report.json_report import write_json
    from jlscan.report.model import build_report
    from jlscan.scan.findings import build_findings
    from jlscan.scan.scanner import scan_project

    if not (MODELS_DIR / BUNDLE_NAME).is_file():
        err.print(
            f"Error: no se encontró el modelo entrenado en {MODELS_DIR / BUNDLE_NAME}. "
            "Reinstala JLScan o genera el bundle con `python scripts/build_bundle.py`."
        )
        raise typer.Exit(code=2)
    try:
        bundle = load_bundle()
    except Exception as exc:  # noqa: BLE001 - joblib/pickle pueden fallar de muchas formas
        err.print(f"Error: no se pudo cargar el modelo ({type(exc).__name__}: {exc}).")
        raise typer.Exit(code=2) from exc

    try:
        result = scan_project(path, bundle, include_tests=include_tests)
    except OSError as exc:
        err.print(f"Error: no se pudo leer el proyecto ({exc}).")
        raise typer.Exit(code=2) from exc
    if not result.discovery.collection.files:
        err.print(f"Aviso: no se encontraron archivos analizables en {path}.")

    findings = build_findings(result, standards_list, threshold)
    if explain and findings:
        with Console(stderr=True).status("Calculando explicaciones LIME…"):
            add_lime_tokens(result, findings, max_explain)

    report = build_report(result, findings, standards_list, threshold)
    written = []
    try:
        if "json" in formats_list:
            written.append(write_json(report, output))
        if "html" in formats_list:
            written.append(write_html(report, output))
    except OSError as exc:
        err.print(f"Error: no se pudieron escribir los reportes en {output} ({exc}).")
        raise typer.Exit(code=1) from exc

    render_console(report, written, Console(), quiet=quiet)


@app.command()
def categories() -> None:
    """Lista las categorías OWASP Top 10:2025 y API Security Top 10:2023."""
    table = Table(title="Categorías de JLScan")
    for column in ("Código", "Categoría (ES)", "Severidad base", "Validación dinámica", "Modelo"):
        table.add_column(column)
    for c in load_catalog():
        table.add_row(
            c.code,
            c.name_es,
            c.severidad_base,
            "sí" if c.requiere_validacion_dinamica else "no",
            "por determinar",
        )
    Console(width=140).print(table)
    typer.echo("Columna «Modelo»: evaluada/no evaluada se indicará con el modelo entrenado (T4.4).")
