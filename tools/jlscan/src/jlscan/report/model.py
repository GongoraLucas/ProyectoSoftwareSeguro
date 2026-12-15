"""Modelo de datos del reporte (T6.4): un único diccionario que consumen consola, JSON y HTML.

Estructura (documentada en ``docs/defensa/06_cli.md``)::

    metadata, summary, services, findings, categories, categories_not_evaluated, skipped_files,
    errors, disclaimer

No calcula nada nuevo sobre el código: solo agrupa lo que producen el descubrimiento, el modelo
y ``findings.py``. ``confidence`` es la probabilidad del modelo y ``severity`` el impacto
estimado; son campos distintos (regla 5).
"""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from typing import Any

from jlscan import __version__
from jlscan.catalog.loader import SEVERITIES, STANDARDS, load_catalog
from jlscan.scan.findings import Finding
from jlscan.scan.scanner import ScanResult

__all__ = ["build_report", "DISCLAIMER", "CONFIDENCE_NOTE", "SCHEMA_VERSION"]

SCHEMA_VERSION = "1.0"
DISCLAIMER = (
    "Los hallazgos son vulnerabilidades POTENCIALES detectadas por un modelo de minería de datos "
    "(no es un LLM) y requieren verificación manual o dinámica; ninguno está confirmado. "
    "Una ausencia de hallazgos no demuestra que el código sea seguro."
)
CONFIDENCE_NOTE = (
    "La confianza es la probabilidad que el modelo asigna a que el fragmento sea vulnerable; "
    "no mide el impacto. La severidad es una estimación independiente basada en la categoría y "
    "en el contexto del servicio."
)
NOT_EVALUATED_REASON = (
    "El conjunto de entrenamiento no tiene ejemplos suficientes para esta categoría "
    "(mínimo 15 en train y al menos 1 en validación y test) o requiere análisis dinámico; "
    "JLScan no emite hallazgos de ella para no asignar categorías sin evidencia."
)


def _counts(items: list[str], order: tuple[str, ...] | None = None) -> dict[str, int]:
    counter = Counter(items)
    if order is None:
        return dict(sorted(counter.items()))
    return {key: counter.get(key, 0) for key in order}


def _service_rows(result: ScanResult, findings: list[Finding]) -> list[dict[str, Any]]:
    rows = []
    for service in result.discovery.services:
        mine = [f for f in findings if f.service == service.name]
        rows.append(
            {
                "name": service.name,
                "path": service.path,
                "languages": service.languages,
                "technologies": service.technologies,
                "manifests": service.manifests,
                "has_dockerfile": service.has_dockerfile,
                "compose_service": service.compose_service,
                "published_ports": service.published_ports,
                "files_analyzed": len(service.files),
                "findings": len(mine),
                "by_severity": _counts([f.severity for f in mine], SEVERITIES),
            }
        )
    known = {s.name for s in result.discovery.services}
    for name in dict.fromkeys(f.service for f in findings if f.service not in known):
        mine = [f for f in findings if f.service == name]
        rows.append(
            {
                "name": name, "path": ".", "languages": [], "technologies": [],
                "manifests": [], "has_dockerfile": False, "compose_service": None,
                "published_ports": [], "files_analyzed": len({f.path for f in mine}),
                "findings": len(mine),
                "by_severity": _counts([f.severity for f in mine], SEVERITIES),
            }
        )  # fmt: skip
    return rows


def _category_rows(
    result: ScanResult, findings: list[Finding], standards: tuple[str, ...]
) -> list[dict[str, Any]]:
    evaluated = set(result.bundle.evaluated_categories)
    per_code: Counter[str] = Counter()
    for f in findings:
        per_code.update([*f.owasp2025, *f.api2023])
    rows = []
    for cat in load_catalog():
        if cat.standard not in standards:
            continue
        rows.append(
            {
                "code": cat.code,
                "standard": cat.standard,
                "name_es": cat.name_es,
                "name_en": cat.name_en,
                "evaluated": cat.code in evaluated,
                "findings": per_code.get(cat.code, 0),
            }
        )
    return rows


def build_report(
    result: ScanResult,
    findings: list[Finding],
    standards: tuple[str, ...] | list[str] = STANDARDS,
    threshold: float | None = None,
    generated_at: datetime | None = None,
) -> dict[str, Any]:
    """Reporte completo y serializable (todo son tipos JSON)."""
    standards = tuple(standards)
    discovery = result.discovery
    categories = _category_rows(result, findings, standards)
    not_evaluated = [
        {"code": c["code"], "standard": c["standard"], "name_es": c["name_es"],
         "reason": NOT_EVALUATED_REASON}
        for c in categories
        if not c["evaluated"]
    ]  # fmt: skip
    stamp = (generated_at or datetime.now(UTC)).replace(microsecond=0)
    files_total = len(discovery.collection.files)
    return {
        "metadata": {
            "tool": "JLScan",
            "tool_version": __version__,
            "schema_version": SCHEMA_VERSION,
            "generated_at": stamp.isoformat(),
            "project": discovery.root.name,
            "project_path": str(discovery.root),
            "standards": list(standards),
            "threshold": threshold,
            "model_version": f"jlscan-{result.bundle.dataset_hash[:8]}",
            "model_trained_at": result.bundle.trained_at,
            "tau1": result.bundle.card.get("stage1", {}).get("tau1"),
            "seed": result.bundle.seed,
            "confidence_note": CONFIDENCE_NOTE,
        },
        "summary": {
            "services": len(discovery.microservices) or len(discovery.services),
            "files_analyzed": result.files_analyzed,
            "files_skipped": len(discovery.collection.skipped),
            "files_total_collected": files_total,
            "fragments_analyzed": int(len(result.fragments)),
            "findings": len(findings),
            "by_severity": _counts([f.severity for f in findings], SEVERITIES),
            "by_status": _counts([f.status for f in findings]),
            "by_service": _counts([f.service for f in findings]),
            "by_category": _counts([c for f in findings for c in (*f.owasp2025, *f.api2023)]),
            "categories_evaluated": sum(1 for c in categories if c["evaluated"]),
            "categories_not_evaluated": len(not_evaluated),
        },
        "services": _service_rows(result, findings),
        "findings": [f.to_dict() for f in findings],
        "categories": categories,
        "categories_not_evaluated": not_evaluated,
        "skipped_files": [
            {"path": s.path, "reason": s.reason} for s in discovery.collection.skipped
        ],
        "skipped_by_reason": discovery.collection.skipped_by_reason(),
        "errors": list(result.errors),
        "disclaimer": DISCLAIMER,
    }
