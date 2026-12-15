"""Severidad estimada de un hallazgo (T6.3). **Independiente de la confianza del modelo.**

Parte de la severidad base de la categoría (catálogo) y la ajusta un nivel como máximo hacia
arriba o hacia abajo según el contexto observable del fragmento y del servicio. Siempre devuelve
un texto de justificación.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from jlscan.catalog.loader import SEVERITIES, Category
from jlscan.scan.discovery import Service

PENDING_BASE = "MEDIA"
_TEST_PARTS = frozenset(
    {"test", "tests", "__tests__", "example", "examples", "sample", "samples", "demo", "fixtures",
     "mock", "mocks", "docs"}
)  # fmt: skip
_TEST_FILE = re.compile(r"(^test_|_test\.|\.(test|spec)\.|^conftest\.)", re.IGNORECASE)
_PROD = re.compile(r"(^|[\W_])(prod|production)([\W_]|$)", re.IGNORECASE)
_PLACEHOLDER = re.compile(
    r"changeme|change_me|example|placeholder|dummy|your[-_ ]|xxx|<[^>]+>|\$\{|todo|secret123|test",
    re.IGNORECASE,
)
_STRING_LITERAL = re.compile(r"""["']([^"'\s]{12,})["']""")


@dataclass(frozen=True)
class Severity:
    level: str
    justification: str
    modifiers: list[str] = field(default_factory=list)


def looks_like_real_secret(line: str) -> bool:
    """¿La línea contiene un literal largo que no parece un marcador de posición?"""
    return any(not _PLACEHOLDER.search(m) for m in _STRING_LITERAL.findall(line))


def is_test_or_example(path: str) -> bool:
    p = PurePosixPath(path)
    return any(part.lower() in _TEST_PARTS for part in p.parts[:-1]) or bool(
        _TEST_FILE.search(p.name)
    )


def is_prod_profile(path: str) -> bool:
    return bool(_PROD.search(PurePosixPath(path).name))


def _shift(level: str, delta: int) -> str:
    return SEVERITIES[max(0, min(len(SEVERITIES) - 1, SEVERITIES.index(level) + delta))]


def estimate_severity(
    categories: Iterable[Category],
    active_signals: set[str],
    service: Service,
    path: str,
    evidence_text: str = "",
    has_compose: bool = False,
) -> Severity:
    """Severidad = base de la categoría (la más alta si hay varias) ± contexto (máx. ±1 nivel).

    ``path`` es relativa a la raíz; ``evidence_text`` es el texto de las líneas de evidencia.
    """
    cats = list(categories)
    if cats:
        top = max(cats, key=lambda c: SEVERITIES.index(c.severidad_base))
        base = top.severidad_base
        reason = f"Base {base} por {top.code}: {top.severidad_justificacion}"
    else:
        base = PENDING_BASE
        reason = (
            f"Base {base} provisional: el modelo no asignó categoría, así que no hay severidad "
            "propia de categoría que aplicar."
        )
    up: list[str] = []
    down: list[str] = []
    if service.published_ports and "route_handler" in active_signals:
        up.append(f"el servicio publica puertos ({', '.join(service.published_ports)}) y el "
                  "fragmento expone rutas")  # fmt: skip
    if "hardcoded_secret" in active_signals and looks_like_real_secret(evidence_text):
        up.append("hay un secreto embebido que no parece un marcador de posición")
    if is_prod_profile(path):
        up.append("el archivo corresponde a un perfil de producción")
    if has_compose and service.compose_service and not service.published_ports:
        down.append("el servicio es interno (no publica puertos en docker-compose)")
    if is_test_or_example(path):
        down.append("el archivo parece de test o ejemplo")
    delta = max(-1, min(1, len(up) - len(down)))
    level = _shift(base, delta)
    parts = [reason]
    if up:
        parts.append("Agravantes: " + "; ".join(up) + ".")
    if down:
        parts.append("Atenuantes: " + "; ".join(down) + ".")
    if len(up) - len(down) != delta:
        parts.append("El ajuste de contexto se limita a un nivel.")
    parts.append(f"Severidad final: {level}. No depende de la confianza del modelo.")
    return Severity(level, " ".join(parts), [*up, *down])
