"""Reporte JSON (``analisis.json``)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

__all__ = ["JSON_NAME", "write_json"]

JSON_NAME = "analisis.json"


def write_json(report: dict[str, Any], output_dir: Path) -> Path:
    """Escribe el reporte en ``output_dir/analisis.json`` (UTF-8, sin escapar acentos)."""
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / JSON_NAME
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return path
