"""Carga y consulta del catálogo de las 20 categorías OWASP de JLScan."""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import yaml

CATALOG_PATH = Path(__file__).with_name("owasp_catalog.yaml")
SEVERITIES = ("BAJA", "MEDIA", "ALTA", "CRITICA")
STANDARDS = ("owasp2025", "api2023")


@dataclass(frozen=True)
class Category:
    """Una categoría del catálogo."""

    code: str
    standard: str
    name_es: str
    name_en: str
    description: str
    recommendation: str
    severidad_base: str
    severidad_justificacion: str
    requiere_validacion_dinamica: bool


@lru_cache(maxsize=1)
def load_catalog() -> tuple[Category, ...]:
    """Lee el YAML y devuelve las categorías en orden (Top 10:2025 y luego API:2023)."""
    data = yaml.safe_load(CATALOG_PATH.read_text(encoding="utf-8"))
    return tuple(
        Category(**{k: " ".join(str(v).split()) if isinstance(v, str) else v for k, v in e.items()})
        for e in data["categories"]
    )


def get_category(code: str) -> Category:
    """Devuelve la categoría por código oficial (p. ej. `A01:2025`)."""
    for category in load_catalog():
        if category.code == code:
            return category
    raise KeyError(f"Categoría desconocida: {code}")


def categories_for(standards: list[str] | tuple[str, ...]) -> list[Category]:
    """Filtra el catálogo por estándar (`owasp2025`, `api2023`)."""
    return [c for c in load_catalog() if c.standard in standards]
