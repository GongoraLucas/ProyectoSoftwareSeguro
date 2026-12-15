"""Reporte HTML autocontenido (``analisis.html``): Jinja2, CSS/JS inline, sin CDN.

Todo el contenido proveniente del código analizado se escapa (``autoescape``) y el JS no
interpola datos: filtra leyendo atributos ``data-*`` ya escapados.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

__all__ = ["HTML_NAME", "render_html", "write_html"]

HTML_NAME = "analisis.html"
TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"


def render_html(report: dict[str, Any]) -> str:
    env = Environment(
        loader=FileSystemLoader(TEMPLATES_DIR),
        autoescape=select_autoescape(["html"], default=True),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    return env.get_template("report.html.j2").render(r=report)


def write_html(report: dict[str, Any], output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / HTML_NAME
    path.write_text(render_html(report), encoding="utf-8")
    return path
