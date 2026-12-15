"""Validación de independencia de particiones y estadísticas post-transformación (T3.4).

Dos familias de comprobaciones:

* **No fuga**: ningún ``id``, ``norm_hash`` ni ``group_id`` compartido entre particiones y el
  vocabulario TF-IDF aprendido solo contiene términos presentes en train.
* **Estadísticas**: forma, densidad, filas vacías, valores no finitos y cobertura del vocabulario
  (qué fracción de los tokens de val/test es conocida por el ajuste en train).
"""

from __future__ import annotations

from itertools import combinations

import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.compose import ColumnTransformer

from jlscan.features.pipeline import CodeTokenizer

__all__ = ["leakage_report", "post_transform_stats", "vocabulary_coverage"]

SPLIT_NAMES = ("train", "val", "test")
LEAK_KEYS = ("id", "norm_hash", "group_id")


def leakage_report(splits: dict[str, pd.DataFrame]) -> pd.DataFrame:
    """Cuenta valores compartidos entre cada par de particiones para ``LEAK_KEYS``."""
    rows = []
    for a, b in combinations(splits, 2):
        for key in LEAK_KEYS:
            shared = set(splits[a][key].dropna()) & set(splits[b][key].dropna())
            rows.append({"pair": f"{a}-{b}", "key": key, "shared": len(shared)})
    return pd.DataFrame(rows)


def vocabulary_coverage(ct: ColumnTransformer, splits: dict[str, pd.DataFrame]) -> pd.DataFrame:
    """Fracción de tokens (ocurrencias) de cada partición que pertenece al vocabulario de train."""
    tfidf = ct.named_transformers_["tfidf"].named_steps["tfidf"]
    vocab = {t for t in tfidf.vocabulary_ if " " not in t}
    tokenizer = CodeTokenizer()
    rows = []
    for name, df in splits.items():
        toks = [t for text in tokenizer.transform(df) for t in text.split()]
        known = sum(t in vocab for t in toks)
        rows.append(
            {
                "split": name,
                "tokens": len(toks),
                "known_tokens": known,
                "coverage": round(known / max(len(toks), 1), 4),
            }
        )
    return pd.DataFrame(rows)


def post_transform_stats(matrices: dict[str, sparse.spmatrix]) -> pd.DataFrame:
    """Forma, densidad, filas vacías, no finitos y rango de valores por partición."""
    rows = []
    for name, m in matrices.items():
        csr = sparse.csr_matrix(m)
        data = csr.data
        rows.append(
            {
                "split": name,
                "rows": csr.shape[0],
                "features": csr.shape[1],
                "density": round(csr.nnz / (csr.shape[0] * csr.shape[1]), 6),
                "empty_rows": int((np.diff(csr.indptr) == 0).sum()),
                "non_finite": int((~np.isfinite(data)).sum()),
                "min": float(data.min()) if data.size else 0.0,
                "max": float(data.max()) if data.size else 0.0,
            }
        )
    return pd.DataFrame(rows)
