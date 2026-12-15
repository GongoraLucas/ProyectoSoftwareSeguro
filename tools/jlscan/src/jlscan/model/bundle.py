"""Serialización del modelo: bundle ``joblib`` + ``model_card.json`` legible (T4.4).

El escaneo solo **carga** el bundle; nunca reentrena (regla 3).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import joblib

__all__ = ["Bundle", "MODELS_DIR", "BUNDLE_NAME", "CARD_NAME", "save_bundle", "load_bundle"]

MODELS_DIR = Path(__file__).resolve().parents[1] / "models"
BUNDLE_NAME = "jlscan_model.joblib"
CARD_NAME = "model_card.json"


@dataclass
class Bundle:
    """Todo lo necesario para predecir sobre DataFrames con ``text`` y metadatos."""

    pipeline: Any  # ColumnTransformer ajustado solo con train (comparte ambas etapas)
    model_e1: Any  # binario: ¿vulnerable?
    model_e2: Any  # multietiqueta OneVsRest sobre ``labels``
    tau1: float
    tau2: dict[str, float]
    labels: list[str]  # = categorías evaluadas, en el orden de columnas de model_e2
    evaluated_categories: list[str]
    not_evaluated_categories: list[str]
    feature_signals: list[str]
    versions: dict[str, str]
    trained_at: str
    seed: int
    dataset_hash: str
    card: dict[str, Any] = field(default_factory=dict)


def save_bundle(bundle: Bundle, directory: Path = MODELS_DIR) -> tuple[Path, Path]:
    """Guarda ``jlscan_model.joblib`` y ``model_card.json``; devuelve ambas rutas."""
    directory.mkdir(parents=True, exist_ok=True)
    bundle_path, card_path = directory / BUNDLE_NAME, directory / CARD_NAME
    joblib.dump(bundle, bundle_path, compress=3)
    card_path.write_text(json.dumps(bundle.card, indent=2, ensure_ascii=False), encoding="utf-8")
    load_bundle.cache_clear()
    return bundle_path, card_path


@lru_cache(maxsize=2)
def _load(path: str) -> Bundle:
    return joblib.load(path)


def load_bundle(path: Path | None = None) -> Bundle:
    """Carga (y cachea) el bundle serializado."""
    return _load(str(path or MODELS_DIR / BUNDLE_NAME))


load_bundle.cache_clear = _load.cache_clear  # type: ignore[attr-defined]
