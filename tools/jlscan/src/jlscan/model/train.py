"""Entrenamiento de modelos clásicos (fase Model). Sin LLM; todo scikit-learn.

Etapa 1 (binaria, ¿vulnerable?) con Regresión Logística, Random Forest y SVM lineal calibrada.
Etapa 2 (multietiqueta, ¿qué categorías?) con los mismos algoritmos bajo ``OneVsRestClassifier``,
entrenada solo con fragmentos vulnerables y solo para categorías con soporte suficiente.
La búsqueda de hiperparámetros usa ``GroupKFold`` sobre **train** con ``groups=group_id`` (nunca
se usa test). La selección final con el conjunto de validación se hace en T4.3.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.base import BaseEstimator
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score, hamming_loss, precision_score, recall_score
from sklearn.model_selection import GridSearchCV, GroupKFold
from sklearn.multiclass import OneVsRestClassifier
from sklearn.svm import LinearSVC

from jlscan.features.normalize import normalize_label_list

__all__ = [
    "SEED",
    "N_JOBS",
    "CANDIDATES",
    "Candidate",
    "SearchResult",
    "make_search",
    "evaluate_binary",
    "MIN_TRAIN_SUPPORT",
    "select_categories",
    "build_label_matrix",
    "make_search_stage2",
    "run_search_stage2",
    "evaluate_multilabel",
]

SEED = 42
N_JOBS = 4  # AGENTS.md §4: n_jobs ≤ 4
N_SPLITS = 5
MIN_TRAIN_SUPPORT = 15  # soporte mínimo en train para entrar a la Etapa 2 (ARQUITECTURA §2)


@dataclass(frozen=True)
class Candidate:
    """Algoritmo candidato: estimador base + espacio de hiperparámetros moderado."""

    name: str
    estimator: BaseEstimator
    grid: dict[str, list]


def _candidates() -> dict[str, Candidate]:
    return {
        "logreg": Candidate(
            "Regresión logística",
            LogisticRegression(
                class_weight="balanced", max_iter=2000, solver="liblinear", random_state=SEED
            ),
            {"C": [0.1, 1.0, 10.0, 100.0]},
        ),
        "random_forest": Candidate(
            "Random Forest",
            RandomForestClassifier(class_weight="balanced", random_state=SEED, n_jobs=N_JOBS),
            {
                "n_estimators": [150, 300],  # ≤ 300 árboles (AGENTS.md §4)
                "max_depth": [None, 40],
                "min_samples_leaf": [1, 2],
            },
        ),
        "svm_calibrated": Candidate(
            "SVM lineal calibrada",
            CalibratedClassifierCV(
                LinearSVC(class_weight="balanced", random_state=SEED, dual="auto", max_iter=20000),
                method="sigmoid",
                cv=3,
            ),
            {"estimator__C": [0.1, 1.0, 10.0, 100.0]},
        ),
    }


CANDIDATES: dict[str, Candidate] = _candidates()


@dataclass
class SearchResult:
    """Resultado de la búsqueda de un candidato."""

    key: str
    search: GridSearchCV
    fit_seconds: float

    @property
    def best_estimator(self) -> BaseEstimator:
        return self.search.best_estimator_

    def cv_row(self) -> dict[str, object]:
        i = self.search.best_index_
        res = self.search.cv_results_
        return {
            "model": self.key,
            "best_params": str(self.search.best_params_),
            "cv_mean": round(float(res["mean_test_score"][i]), 4),
            "cv_std": round(float(res["std_test_score"][i]), 4),
            "search_seconds": round(self.fit_seconds, 1),
        }


def make_search(key: str, scoring: str = "f1", n_splits: int = N_SPLITS) -> GridSearchCV:
    """``GridSearchCV`` agrupado (``GroupKFold``) para el candidato ``key``."""
    cand = CANDIDATES[key]
    return GridSearchCV(
        cand.estimator,
        cand.grid,
        scoring=scoring,
        cv=GroupKFold(n_splits=n_splits),
        n_jobs=1 if key == "random_forest" else N_JOBS,  # RF ya paraleliza internamente
        refit=True,
        error_score="raise",
    )


def run_search(
    key: str,
    x_train: sparse.spmatrix | np.ndarray,
    y_train: np.ndarray,
    groups: np.ndarray,
    scoring: str = "f1",
) -> SearchResult:
    """Ajusta la búsqueda de hiperparámetros solo con train y agrupa por ``group_id``."""
    search = make_search(key, scoring)
    t0 = time.perf_counter()
    search.fit(x_train, y_train, groups=groups)
    return SearchResult(key, search, time.perf_counter() - t0)


def evaluate_binary(
    model: BaseEstimator, x: sparse.spmatrix | np.ndarray, y: np.ndarray, threshold: float = 0.5
) -> dict[str, float]:
    """Precision/recall/F1 de la clase vulnerable y tiempo de inferencia (ms por fragmento)."""
    t0 = time.perf_counter()
    proba = model.predict_proba(x)[:, 1]
    infer_ms = (time.perf_counter() - t0) / x.shape[0] * 1000
    pred = (proba >= threshold).astype(int)
    return {
        "precision": round(float(precision_score(y, pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y, pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y, pred, zero_division=0)), 4),
        "f1_macro": round(float(f1_score(y, pred, average="macro", zero_division=0)), 4),
        "infer_ms_per_row": round(infer_ms, 3),
    }


def _label_sets(df: pd.DataFrame) -> pd.Series:
    """Unión de categorías Top 10:2025 y API:2023 de cada fila (listas normalizadas)."""
    return pd.Series(
        [
            sorted(set(normalize_label_list(a)) | set(normalize_label_list(b)))
            for a, b in zip(df["owasp2025"], df["api2023"], strict=True)
        ],
        index=df.index,
    )


def select_categories(train: pd.DataFrame, min_support: int = MIN_TRAIN_SUPPORT) -> list[str]:
    """Categorías con ≥ ``min_support`` fragmentos vulnerables en train (orden alfabético).

    El resto queda **no evaluado** (regla 4 de AGENTS.md).
    """
    sets = _label_sets(train[train["is_vulnerable"] == 1])
    counts = pd.Series([c for labels in sets for c in labels]).value_counts()
    return sorted(counts[counts >= min_support].index)


def build_label_matrix(df: pd.DataFrame, categories: list[str]) -> tuple[np.ndarray, np.ndarray]:
    """Matriz de indicadores ``Y`` y máscara de filas utilizables para la Etapa 2.

    Se usan solo filas vulnerables con al menos una categoría evaluada; el resto no aporta
    evidencia de categoría y no se asigna ninguna.
    """
    sets = _label_sets(df)
    y = np.array([[int(c in labels) for c in categories] for labels in sets], dtype=int)
    mask = (df["is_vulnerable"].to_numpy() == 1) & (y.sum(axis=1) > 0)
    return y, mask


def _ovr_candidates() -> dict[str, Candidate]:
    """Mismos candidatos que la Etapa 1, envueltos en ``OneVsRestClassifier``."""
    out = {}
    for key, cand in CANDIDATES.items():
        out[key] = Candidate(
            cand.name,
            OneVsRestClassifier(cand.estimator),
            {f"estimator__{k}": v for k, v in cand.grid.items()},
        )
    return out


def make_search_stage2(
    key: str, scoring: str = "f1_macro", n_splits: int = N_SPLITS
) -> GridSearchCV:
    """``GridSearchCV`` agrupado de la Etapa 2 (multietiqueta, ``f1_macro``)."""
    cand = _ovr_candidates()[key]
    return GridSearchCV(
        cand.estimator,
        cand.grid,
        scoring=scoring,
        cv=GroupKFold(n_splits=n_splits),
        n_jobs=1 if key == "random_forest" else N_JOBS,
        refit=True,
        error_score="raise",
    )


def run_search_stage2(
    key: str,
    x_train: sparse.spmatrix | np.ndarray,
    y_train: np.ndarray,
    groups: np.ndarray,
    scoring: str = "f1_macro",
    n_splits: int = N_SPLITS,
) -> SearchResult:
    """Búsqueda de la Etapa 2 solo con train (filas vulnerables) agrupada por ``group_id``."""
    search = make_search_stage2(key, scoring, n_splits)
    t0 = time.perf_counter()
    search.fit(x_train, y_train, groups=groups)
    return SearchResult(key, search, time.perf_counter() - t0)


def evaluate_multilabel(
    model: BaseEstimator,
    x: sparse.spmatrix | np.ndarray,
    y: np.ndarray,
    categories: list[str],
    threshold: float = 0.5,
) -> tuple[dict[str, float], pd.DataFrame]:
    """Métricas globales (micro/macro, hamming) y tabla por categoría en ``x``."""
    t0 = time.perf_counter()
    proba = model.predict_proba(x)
    infer_ms = (time.perf_counter() - t0) / x.shape[0] * 1000
    pred = (proba >= threshold).astype(int)
    overall = {
        "f1_macro": round(float(f1_score(y, pred, average="macro", zero_division=0)), 4),
        "f1_micro": round(float(f1_score(y, pred, average="micro", zero_division=0)), 4),
        "hamming_loss": round(float(hamming_loss(y, pred)), 4),
        "infer_ms_per_row": round(infer_ms, 3),
    }
    per_cat = pd.DataFrame(
        {
            "categoria": categories,
            "support": y.sum(axis=0),
            "precision": precision_score(y, pred, average=None, zero_division=0).round(4),
            "recall": recall_score(y, pred, average=None, zero_division=0).round(4),
            "f1": f1_score(y, pred, average=None, zero_division=0).round(4),
        }
    )
    return overall, per_cat


def to_frame(rows: list[dict[str, object]]) -> pd.DataFrame:
    """Lista de filas → DataFrame (utilidad para exportar CSV)."""
    return pd.DataFrame(rows)
