"""Predicción en dos etapas con abstención ``PENDIENTE_REVISION`` (T4.4).

El modelo clasifica; aquí solo se aplican los umbrales guardados en el bundle:

* ``p_vuln < τ1``                                   → ``SIN_HALLAZGO``
* ``p_vuln ≥ τ1`` y alguna ``p_cat ≥ τ2[cat]``      → ``REQUIERE_VERIFICACION`` + categorías
* ``p_vuln ≥ τ1`` y ninguna categoría alcanza su τ2 → ``PENDIENTE_REVISION`` (sin categoría)

Nunca se declara una vulnerabilidad "confirmada" (regla 6).
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd

from jlscan.model.bundle import Bundle, load_bundle

__all__ = ["Prediction", "predict", "SIN_HALLAZGO", "REQUIERE_VERIFICACION", "PENDIENTE_REVISION"]

SIN_HALLAZGO = "SIN_HALLAZGO"
REQUIERE_VERIFICACION = "REQUIERE_VERIFICACION"
PENDIENTE_REVISION = "PENDIENTE_REVISION"


@dataclass(frozen=True)
class Prediction:
    """Resultado por fragmento. ``p_vuln`` es confianza del modelo, no severidad."""

    p_vuln: float
    p_cats: dict[str, float]
    labels: list[str]
    status: str


def predict(fragments: pd.DataFrame, bundle: Bundle | None = None) -> list[Prediction]:
    """Predice sobre un DataFrame con ``text``, ``language``, ``fragment_kind``, ``config_type``
    y ``framework``. Carga el bundle cacheado si no se pasa uno."""
    if len(fragments) == 0:
        return []
    b = bundle or load_bundle()
    x = b.pipeline.transform(fragments)
    p_vuln = b.model_e1.predict_proba(x)[:, 1]
    p_cat = b.model_e2.predict_proba(x)
    tau2 = np.array([b.tau2[c] for c in b.labels])
    out: list[Prediction] = []
    for pv, pc in zip(p_vuln, p_cat, strict=True):
        probs = {c: round(float(p), 4) for c, p in zip(b.labels, pc, strict=True)}
        hits = [b.labels[j] for j in np.argsort(-pc) if pc[j] >= tau2[j]]
        if pv < b.tau1:
            status, labels = SIN_HALLAZGO, []
        elif hits:
            status, labels = REQUIERE_VERIFICACION, hits
        else:
            status, labels = PENDIENTE_REVISION, []
        out.append(Prediction(round(float(pv), 4), probs, labels, status))
    return out
