"""Reporte en consola (formato PDF §8.3.1) con ``rich``; legible también sin color."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.markup import escape

__all__ = ["render_console"]

RULE = "=" * 64
SEV_STYLE = {"CRITICA": "bold red", "ALTA": "red", "MEDIA": "yellow", "BAJA": "green"}


def _codes(codes: list[str]) -> str:
    return ", ".join(codes) if codes else "—"


def render_console(
    report: dict[str, Any],
    written: Iterable[Path] = (),
    console: Console | None = None,
    quiet: bool = False,
) -> None:
    """Imprime resumen y, salvo ``quiet``, un bloque por hallazgo."""
    out = console or Console()
    meta, summary = report["metadata"], report["summary"]
    out.print(RULE)
    out.print("JLSCAN - SECURITY SCAN")
    out.print(RULE)
    out.print(f"Proyecto: {escape(meta['project'])}")
    out.print(f"Estándares: {', '.join(meta['standards'])}")
    out.print(f"Microservicios identificados: {summary['services']}")
    for svc in report["services"]:
        langs = ", ".join(svc["languages"]) or "—"
        techs = f" [{', '.join(svc['technologies'])}]" if svc["technologies"] else ""
        out.print(
            f"  - {escape(svc['name'])}: {escape(langs)}{escape(techs)}, "
            f"{svc['files_analyzed']} archivos, {svc['findings']} hallazgos"
        )
    out.print(f"Archivos analizados: {summary['files_analyzed']}")
    if summary["files_skipped"]:
        reasons = ", ".join(f"{n} {r}" for r, n in report["skipped_by_reason"].items())
        out.print(f"Archivos omitidos: {summary['files_skipped']} ({escape(reasons)})")
    for error in report["errors"]:
        out.print(f"Error al analizar: {escape(error)}")
    out.print(f"Hallazgos potenciales: {summary['findings']}")
    sev = ", ".join(f"{k} {v}" for k, v in summary["by_severity"].items() if v)
    if sev:
        out.print(f"Por severidad: {sev}")
    out.print(f"Categorías no evaluadas por el modelo: {summary['categories_not_evaluated']}")

    if not quiet:
        for f in report["findings"]:
            out.print()
            out.print(f"[bold]{f['id']}[/bold]  {escape(f['service'])}")
            out.print(f"  Archivo: {escape(f['file'])}")
            out.print(f"  Línea: {f['line']}")
            out.print(f"  OWASP Top 10: {_codes(f['owasp2025'])}")
            out.print(f"  OWASP API: {_codes(f['api2023'])}")
            if f["cwe"]:
                out.print(f"  CWE: {f['cwe']}")
            out.print(f"  Problema: {escape(f['description'])}")
            out.print(f"  Confianza del modelo: {f['confidence']:.2f}")
            style = SEV_STYLE.get(f["severity"], "")
            out.print(f"  Severidad: [{style}]{f['severity']}[/{style}]" if style else
                      f"  Severidad: {f['severity']}")  # fmt: skip
            out.print(f"  Estado: {f['status']}")

    out.print()
    out.print("AVISO: " + escape(report["disclaimer"]))
    out.print()
    out.print("REPORTES GENERADOS")
    paths = list(written)
    if paths:
        for path in paths:
            out.print(f"  - {escape(str(path))}")
    else:
        out.print("  (ninguno)")
