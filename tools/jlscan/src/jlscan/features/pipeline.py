"""Pipeline de características (fase Modify): TF-IDF + señales manuales + metadatos.

Entrada: ``DataFrame`` con ``text``, ``language``, ``fragment_kind``, ``config_type`` y
``framework``. Todo el preprocesamiento vive dentro del ``ColumnTransformer`` serializable, de modo
que el escáner y LIME reproducen exactamente lo visto en entrenamiento.

Bloques:

* ``tfidf``: tokens de código normalizados (uni/bi-gramas), ``max_features`` ≤ 50k.
* ``signals``: señales manuales (``handcrafted``) escaladas a [0, 1] con ``MaxAbsScaler``.
* ``meta``: one-hot de lenguaje, tipo de fragmento, tipo de config y framework.

Desbalance: base = ``class_weight="balanced"`` en los modelos; ``random_oversample`` queda como
alternativa que solo debe aplicarse a train (nunca a val/test).
"""

from __future__ import annotations

from collections.abc import Sequence

import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import MaxAbsScaler, OneHotEncoder

from jlscan.features.handcrafted import signal_columns, signal_matrix
from jlscan.features.normalize import CODE_COLUMNS, normalize_metadata, tokens_to_text

__all__ = [
    "SEED",
    "META_COLUMNS",
    "CodeTokenizer",
    "SignalExtractor",
    "block_sizes",
    "build_feature_pipeline",
    "feature_summary",
    "random_oversample",
]

SEED = 42
META_COLUMNS = list(CODE_COLUMNS[1:])


class CodeTokenizer(BaseEstimator, TransformerMixin):
    """DataFrame → lista de textos de tokens (``text`` + ``language``), sin estado."""

    def fit(self, X: pd.DataFrame, y: object = None) -> CodeTokenizer:
        return self

    def transform(self, X: pd.DataFrame) -> list[str]:
        df = normalize_metadata(X)
        return [tokens_to_text(t, lang) for t, lang in zip(df["text"], df["language"], strict=True)]

    def get_feature_names_out(self, input_features: object = None) -> np.ndarray:
        return np.array(["tokens"], dtype=object)


class SignalExtractor(BaseEstimator, TransformerMixin):
    """DataFrame → matriz de señales manuales (57 columnas), sin estado."""

    def fit(self, X: pd.DataFrame, y: object = None) -> SignalExtractor:
        return self

    def transform(self, X: pd.DataFrame) -> np.ndarray:
        df = normalize_metadata(X)
        return signal_matrix(df["text"], df["language"]).to_numpy(dtype=float)

    def get_feature_names_out(self, input_features: object = None) -> np.ndarray:
        return np.array(signal_columns(), dtype=object)


class _Meta(BaseEstimator, TransformerMixin):
    """Normaliza los metadatos (nulos → ``none``, minúsculas) antes del one-hot."""

    def fit(self, X: pd.DataFrame, y: object = None) -> _Meta:
        return self

    def transform(self, X: pd.DataFrame) -> pd.DataFrame:
        return normalize_metadata(X)[META_COLUMNS]

    def get_feature_names_out(self, input_features: object = None) -> np.ndarray:
        return np.array(META_COLUMNS, dtype=object)


def build_feature_pipeline(
    max_features: int = 30_000,
    ngram_range: tuple[int, int] = (1, 2),
    min_df: int = 2,
) -> ColumnTransformer:
    """Construye el ``ColumnTransformer`` sin ajustar (hacer ``fit`` solo con train)."""
    if max_features > 50_000:
        raise ValueError("max_features debe ser ≤ 50 000 (límite de memoria, AGENTS.md §4)")
    from sklearn.pipeline import Pipeline

    code_cols = ["text", "language"]
    tfidf = Pipeline(
        [
            ("tokens", CodeTokenizer()),
            (
                "tfidf",
                TfidfVectorizer(
                    token_pattern=r"\S+",
                    lowercase=False,
                    ngram_range=ngram_range,
                    min_df=min_df,
                    max_features=max_features,
                    sublinear_tf=True,
                    dtype=np.float32,
                ),
            ),
        ]
    )
    signals = Pipeline([("signals", SignalExtractor()), ("scale", MaxAbsScaler())])
    meta = Pipeline(
        [
            ("norm", _Meta()),
            ("onehot", OneHotEncoder(handle_unknown="ignore", dtype=np.float32)),
        ]
    )
    return ColumnTransformer(
        [
            ("tfidf", tfidf, code_cols),
            ("signals", signals, code_cols),
            ("meta", meta, ["language", "fragment_kind", "config_type", "framework"]),
        ],
        sparse_threshold=1.0,
        verbose_feature_names_out=True,
    )


def block_sizes(ct: ColumnTransformer) -> dict[str, int]:
    """Número de características por bloque (el ``ColumnTransformer`` debe estar ajustado)."""
    names = ct.get_feature_names_out()
    sizes: dict[str, int] = {}
    for n in names:
        block = str(n).split("__", 1)[0]
        sizes[block] = sizes.get(block, 0) + 1
    return sizes


def feature_summary(ct: ColumnTransformer, X: sparse.spmatrix | np.ndarray) -> pd.DataFrame:
    """Resumen por bloque: nº de features, densidad y feature de mayor varianza."""
    names = np.asarray(ct.get_feature_names_out(), dtype=str)
    mat = sparse.csr_matrix(X)
    mean = np.asarray(mat.mean(axis=0)).ravel()
    sq = np.asarray(mat.multiply(mat).mean(axis=0)).ravel()
    var = sq - mean**2
    blocks = np.array([n.split("__", 1)[0] for n in names])
    rows = []
    for block in dict.fromkeys(blocks):
        idx = np.where(blocks == block)[0]
        sub = mat[:, idx]
        top = idx[np.argsort(var[idx])[::-1][:3]]
        rows.append(
            {
                "block": block,
                "n_features": len(idx),
                "density": round(sub.nnz / (sub.shape[0] * max(len(idx), 1)), 6),
                "top_variance_features": "; ".join(names[top]),
            }
        )
    return pd.DataFrame(rows)


def random_oversample(
    df: pd.DataFrame, label: Sequence[int] | pd.Series, seed: int = SEED
) -> pd.DataFrame:
    """Sobremuestreo aleatorio de la clase minoritaria. **Solo para train.**

    Devuelve un DataFrame con filas duplicadas (índice reiniciado). Alternativa a
    ``class_weight="balanced"``; se compara en validación en notebook 03.
    """
    y = pd.Series(list(label), index=df.index)
    counts = y.value_counts()
    target = counts.max()
    rng = np.random.default_rng(seed)
    parts = [df]
    for cls, n in counts.items():
        if n < target:
            pool = y.index[y == cls].to_numpy()
            parts.append(df.loc[rng.choice(pool, size=target - n, replace=True)])
    return pd.concat(parts).reset_index(drop=True)
