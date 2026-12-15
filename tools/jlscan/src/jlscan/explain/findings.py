"""LIME aplicado a los hallazgos del escaneo (`jlscan scan --explain`).

Solo añade ``evidence.lime_tokens``: no cambia categoría, confianza ni severidad.
"""

from __future__ import annotations

from collections.abc import Callable

from jlscan.explain.lime_explainer import E1, explain_fragment
from jlscan.scan.findings import Finding
from jlscan.scan.scanner import ScanResult

__all__ = ["add_lime_tokens"]

DEFAULT_MAX_EXPLAIN = 10
TOKENS_PER_FINDING = 6


def _fragment_of(result: ScanResult, finding: Finding):
    """Fila del fragmento que originó el hallazgo (mismo archivo, contiene la línea)."""
    frame = result.fragments
    sel = frame[
        (frame["file"] == finding.path)
        & (frame["start_line"] <= finding.line)
        & (frame["end_line"] >= finding.line)
        & (frame["end_line"] == finding.end_line)
    ]
    return sel.iloc[0] if len(sel) else None


def add_lime_tokens(
    result: ScanResult,
    findings: list[Finding],
    max_explain: int = DEFAULT_MAX_EXPLAIN,
    progress: Callable[[int, int], None] | None = None,
) -> int:
    """Explica con LIME los primeros ``max_explain`` hallazgos; devuelve cuántos explicó.

    El objetivo es la categoría de mayor confianza del hallazgo o, si está pendiente de
    revisión, la probabilidad de la Etapa 1 (vulnerable).
    """
    done = 0
    todo = findings[: max(0, max_explain)]
    for k, finding in enumerate(todo, start=1):
        row = _fragment_of(result, finding)
        if row is None:
            continue
        cats = finding.category_confidence
        target = max(cats, key=cats.get) if cats else E1
        exp = explain_fragment(row, target=target, bundle=result.bundle)
        finding.evidence["lime_tokens"] = [
            f"{token} ({weight:+.3f}) → {'sube' if weight > 0 else 'baja'} la probabilidad de "
            f"{'vulnerable' if target == E1 else target}"
            for token, weight in exp.weights[:TOKENS_PER_FINDING]
        ]
        done += 1
        if progress:
            progress(k, len(todo))
    return done
