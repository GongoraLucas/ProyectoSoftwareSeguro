"""Umbrales τ1 (Etapa 1) y τ2 por categoría (Etapa 2), elegidos solo en validación.

Regla 7/AGENTS: test jamás participa en la elección de umbrales.
"""

from __future__ import annotations

import numpy as np
from sklearn.metrics import f1_score

__all__ = ["DEFAULT_TAU", "MIN_VAL_POSITIVES", "choose_tau1", "choose_tau2"]

DEFAULT_TAU = 0.5
MIN_VAL_POSITIVES = 3  # con menos positivos en val, el máximo de F1 no es fiable
_GRID = np.round(np.arange(0.05, 0.96, 0.01), 2)


def _best_threshold(y: np.ndarray, proba: np.ndarray, min_recall: float | None) -> float:
    """Umbral de máximo F1 (desempate: el más cercano a 0.5); filtra por recall mínimo si aplica."""
    best_t, best_key = DEFAULT_TAU, (-1.0, 0.0)
    for t in _GRID:
        pred = (proba >= t).astype(int)
        tp = int(((pred == 1) & (y == 1)).sum())
        recall = tp / max(int((y == 1).sum()), 1)
        if min_recall is not None and recall < min_recall:
            continue
        key = (float(f1_score(y, pred, zero_division=0)), -abs(float(t) - DEFAULT_TAU))
        if key > best_key:
            best_t, best_key = float(t), key
    return best_t


def choose_tau1(y_val: np.ndarray, p_val: np.ndarray, min_recall: float | None = None) -> float:
    """τ1: umbral que maximiza F1 de la clase vulnerable en validación (o con recall mínimo)."""
    return _best_threshold(np.asarray(y_val), np.asarray(p_val), min_recall)


def choose_tau2(
    y_val: np.ndarray, p_val: np.ndarray, categories: list[str]
) -> tuple[dict[str, float], dict[str, str]]:
    """τ2 por categoría (máx. F1 en val).

    Categorías con menos de ``MIN_VAL_POSITIVES`` positivos en val conservan 0.5 y se anota el
    motivo en el segundo diccionario (``'max_f1'`` o ``'default_poco_soporte'``).
    """
    tau: dict[str, float] = {}
    how: dict[str, str] = {}
    for j, cat in enumerate(categories):
        y = np.asarray(y_val)[:, j]
        if int(y.sum()) < MIN_VAL_POSITIVES:
            tau[cat], how[cat] = DEFAULT_TAU, "default_poco_soporte"
        else:
            tau[cat], how[cat] = _best_threshold(y, np.asarray(p_val)[:, j], None), "max_f1"
    return tau, how
