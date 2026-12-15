"""Construcción de hallazgos a partir de las predicciones del modelo (T6.3).

Un hallazgo = un fragmento con ``p_vuln ≥ τ1``. La **categoría la fija el modelo**
(``labels`` de Etapa 2); aquí solo se localiza la línea, se reúne la evidencia, se estima la
severidad y se redacta. Las reglas nunca asignan categorías (regla 2); ``related_categories``
es informativo (relaciones entre estándares) y no amplía ``owasp2025``/``api2023``.

Estados: ``REQUIERE_VERIFICACION`` o ``PENDIENTE_REVISION``; jamás «confirmada» (regla 6).
"""

from __future__ import annotations

import csv
import hashlib
from dataclasses import asdict, dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from jlscan.catalog.loader import SEVERITIES, STANDARDS, Category, get_category
from jlscan.features.handcrafted import SIGNALS, compute_signals
from jlscan.scan.scanner import ScanResult
from jlscan.scan.severity import estimate_severity

__all__ = ["Finding", "build_findings", "REQUIRED_FIELDS"]

CATALOG_DIR = Path(__file__).resolve().parents[1] / "catalog"
SNIPPET_LINES = 15
MAX_SIGNALS = 8
PENDING_RECOMMENDATION = (
    "Revisar manualmente el fragmento: el modelo detecta patrones asociados a código vulnerable "
    "pero sin evidencia suficiente para asignar una categoría OWASP."
)
# Pistas de remediación por señal (describen la corrección, nunca asignan categoría).
SIGNAL_HINTS = {
    "sql_concat": "Usar consultas parametrizadas en lugar de concatenar entradas.",
    "command_exec": "Evitar ejecutar comandos con datos externos; usar APIs sin shell.",
    "hardcoded_secret": "Mover el secreto a variables de entorno o a un gestor y rotarlo.",
    "default_credentials": "Eliminar credenciales por defecto y exigir su definición por entorno.",
    "weak_hash": "Sustituir el hash débil por SHA-256+ (o bcrypt/argon2 para contraseñas).",
    "weak_cipher": "Usar AES-GCM u otro cifrado moderno en lugar del algoritmo débil.",
    "insecure_random": "Usar un generador criptográficamente seguro (secrets, SecureRandom).",
    "tls_verification_disabled": "Reactivar la verificación de certificados TLS.",
    "cors_wildcard": "Restringir CORS a los orígenes necesarios en lugar de `*`.",
    "debug_enabled": "Desactivar el modo debug fuera de desarrollo.",
    "stacktrace_exposed": "No devolver trazas de pila al cliente; registrarlas en el servidor.",
    "route_without_auth": "Proteger la ruta con autenticación y autorización explícitas.",
    "listing_without_limit": "Paginar y acotar los listados (límite máximo por petición).",
    "unsafe_deserialization": "No deserializar datos no confiables; usar formatos simples.",
    "url_from_user_input": "Validar el destino de las URL con una lista blanca antes de llamar.",
    "jwt_unverified": "Verificar firma, expiración y audiencia de los JWT.",
    "mass_assignment": "Aceptar solo una lista blanca de campos (DTO) al enlazar entradas.",
}
REQUIRED_FIELDS = (
    "id", "service", "file", "line", "description", "evidence", "owasp2025", "api2023", "cwe",
    "confidence", "severity", "severity_justification", "recommendation", "status",
)  # fmt: skip


@dataclass
class Finding:
    """Hallazgo potencial. Los 13 campos del PDF + trazabilidad (todos presentes en el JSON)."""

    id: str
    fingerprint: str
    service: str
    file: str  # relativa al servicio
    path: str  # relativa a la raíz del proyecto
    line: int
    end_line: int
    description: str
    evidence: dict[str, Any]
    owasp2025: list[str]
    api2023: list[str]
    cwe: str | None
    cwe_note: str
    confidence: float  # p_vuln del modelo (≠ severidad)
    category_confidence: dict[str, float]
    severity: str
    severity_justification: str
    recommendation: str
    status: str
    related_categories: list[dict[str, str]] = field(default_factory=list)
    needs_dynamic_validation: bool = False
    model_version: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@lru_cache(maxsize=1)
def _cwe_prior() -> dict[str, tuple[str, float, int]]:
    with (CATALOG_DIR / "cwe_by_category.csv").open(encoding="utf-8", newline="") as fh:
        return {
            r["category"]: (r["cwe"], float(r["share"]), int(r["n_train"]))
            for r in csv.DictReader(fh)
        }


@lru_cache(maxsize=1)
def _relations() -> list[dict[str, str]]:
    with (CATALOG_DIR / "owasp_relations.csv").open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def related_categories(codes: list[str]) -> list[dict[str, str]]:
    """Categorías del otro estándar relacionadas (informativo; no se añaden al hallazgo)."""
    out: list[dict[str, str]] = []
    for row in _relations():
        a, b = row["owasp2025"], row["api2023"]
        for mine, other in ((a, b), (b, a)):
            if mine in codes and other not in codes:
                out.append(
                    {"code": other, "relation": row["relacion"], "note": row["justificacion"]}
                )
    seen: set[str] = set()
    return [r for r in out if not (r["code"] in seen or seen.add(r["code"]))]


def pick_cwe(codes: list[str]) -> tuple[str | None, str]:
    """CWE más frecuente de la categoría en train, solo si domina; si no, ``None`` justificado."""
    prior = _cwe_prior()
    for code in codes:
        cwe, share, n = prior.get(code, ("", 0.0, 0))
        if cwe:
            return cwe, (
                f"{cwe} es el CWE más frecuente de {code} en el conjunto de entrenamiento "
                f"({share:.0%} de {n}); es indicativo, no confirma la debilidad concreta."
            )
    return None, (
        "No puede establecerse un CWE: en el entrenamiento la categoría reúne CWE heterogéneos "
        "o muy pocos ejemplos, y asignar uno sería arbitrario."
    )


def _signal_weights(bundle) -> tuple[dict[str, int], np.ndarray, np.ndarray]:
    """Índice de columna de cada señal y coeficientes de E1 y E2 sobre ellas."""
    names = [str(n) for n in bundle.pipeline.get_feature_names_out()]
    index = {n.split("__", 1)[1]: i for i, n in enumerate(names) if n.startswith("signals__")}
    cols = list(index.values())
    w1 = bundle.model_e1.coef_[0][cols]
    w2 = np.vstack([e.coef_[0][cols] for e in bundle.model_e2.estimators_])
    return {n: k for k, n in enumerate(index)}, w1, w2


def _snippet(text: str, start_line: int, line: int) -> tuple[str, int]:
    """Hasta 15 líneas del fragmento alrededor de ``line`` (números de archivo)."""
    lines = text.splitlines()
    first = max(0, min(line - start_line - 3, len(lines) - SNIPPET_LINES))
    first = max(first, 0)
    return "\n".join(lines[first : first + SNIPPET_LINES]), start_line + first


def _description(cats: list[Category], conf: float, signals: list[str]) -> str:
    seen = f" Señales observadas: {', '.join(signals)}." if signals else ""
    if not cats:
        return (
            f"Patrones asociados a código vulnerable (confianza {conf:.2f}) sin evidencia "
            f"suficiente para asignar una categoría OWASP; requiere revisión manual.{seen}"
        )
    names = "; ".join(f"{c.name_es} ({c.code})" for c in cats)
    return f"Posible problema de categoría {names}. {cats[0].description}{seen}"


def _recommendation(cats: list[Category], signals: list[str]) -> str:
    if not cats:
        return PENDING_RECOMMENDATION
    parts = list(dict.fromkeys(c.recommendation for c in cats))
    hints = [SIGNAL_HINTS[s] for s in signals if s in SIGNAL_HINTS][:3]
    return " ".join(parts + hints)


def build_findings(
    result: ScanResult,
    standards: tuple[str, ...] | list[str] = STANDARDS,
    threshold: float | None = None,
) -> list[Finding]:
    """Hallazgos ordenados por severidad y confianza (``JLS-001``…).

    ``standards`` filtra las categorías informadas; un hallazgo cuyas categorías quedan todas
    fuera del filtro se omite. ``threshold`` exige además ``p_vuln ≥ threshold``.
    """
    flagged = result.flagged
    if threshold is not None and len(flagged):
        flagged = flagged[flagged["p_vuln"] >= threshold]
    if len(flagged) == 0:
        return []
    bundle = result.bundle
    sig_pos, w1, w2 = _signal_weights(bundle)
    sig_cols = [i for i, n in enumerate(bundle.pipeline.get_feature_names_out())
                if str(n).startswith("signals__")]  # fmt: skip
    dense = bundle.pipeline.transform(flagged)[:, sig_cols]
    dense = dense.toarray() if hasattr(dense, "toarray") else np.asarray(dense)
    services = {s.name: s for s in result.discovery.services}
    has_compose = bool(result.discovery.compose_files)
    version = f"jlscan-{bundle.dataset_hash[:8]}"

    drafts: list[Finding] = []
    for i, row in enumerate(flagged.to_dict("records")):
        all_cats = [get_category(c) for c in row["labels"]]
        cats = [c for c in all_cats if c.standard in standards]
        if all_cats and not cats:
            continue
        top = row["labels"][0] if row["labels"] else None
        weights = w2[bundle.labels.index(top)] if top else w1
        contrib = weights * dense[i]
        found = {n: r.lines for n, r in compute_signals(row["text"], row["language"]).items()
                 if r.lines and n in SIGNALS}  # fmt: skip
        ranked = sorted(((contrib[sig_pos[n]], n) for n in found if n in sig_pos), reverse=True)
        support = [(c, n) for c, n in ranked if c > 0][:MAX_SIGNALS]
        start = int(row["start_line"])
        line = start + found[support[0][1]][0] - 1 if support else start
        snippet, snippet_start = _snippet(row["text"], start, line)
        evidence_lines = {start + ln - 1 for _, n in support for ln in found[n]}
        text_lines = row["text"].splitlines()
        ev_text = "\n".join(text_lines[ln - start] for ln in sorted(evidence_lines)
                            if 0 <= ln - start < len(text_lines))  # fmt: skip
        active = {n for _, n in support} | set(found)
        service = services.get(row["service"]) or result.discovery.service_for(row["file"])
        sev = estimate_severity(cats, active, service, row["file"], ev_text, has_compose)
        codes = [c.code for c in cats]
        cwe, cwe_note = pick_cwe(codes)
        prefix = "" if service.is_root or service.path == "." else service.path + "/"
        rel_in_service = (
            row["file"][len(prefix) :] if row["file"].startswith(prefix) else row["file"]
        )
        signal_names = [n for _, n in support]
        fp = hashlib.sha1(
            "|".join([row["service"], row["file"], str(line), *sorted(codes)]).encode()
        ).hexdigest()[:12]
        finding = Finding(
            id="",
            fingerprint=fp,
            service=row["service"],
            file=rel_in_service,
            path=row["file"],
            line=line,
            end_line=int(row["end_line"]),
            description=_description(cats, float(row["p_vuln"]), signal_names),
            evidence={
                "signals": [
                    {
                        "name": n,
                        "family": SIGNALS[n].family,
                        "weight": round(float(c), 3),
                        "lines": [start + ln - 1 for ln in found[n]],
                    }
                    for c, n in support
                ],
                "snippet": snippet,
                "snippet_start_line": snippet_start,
                "fragment": row.get("name") or row.get("unit") or "",
                "lime_tokens": [],
            },  # fmt: skip
            owasp2025=[c.code for c in cats if c.standard == "owasp2025"],
            api2023=[c.code for c in cats if c.standard == "api2023"],
            cwe=cwe,
            cwe_note=cwe_note,
            confidence=round(float(row["p_vuln"]), 2),
            category_confidence={c: round(float(row["p_cats"][c]), 2) for c in codes},
            severity=sev.level,
            severity_justification=sev.justification,
            recommendation=_recommendation(cats, signal_names),
            status=row["status"],
            related_categories=related_categories(codes),
            needs_dynamic_validation=any(c.requiere_validacion_dinamica for c in cats),
            model_version=version,
        )
        drafts.append(finding)
    order = sorted(
        drafts,
        key=lambda f: (-SEVERITIES.index(f.severity), -f.confidence, f.service, f.path, f.line),
    )
    for n, finding in enumerate(order, start=1):
        finding.id = f"JLS-{n:03d}"
    return order


def to_frame(findings: list[Finding]) -> pd.DataFrame:
    """Tabla plana (útil para pruebas y notebooks)."""
    return pd.DataFrame([f.to_dict() for f in findings])
