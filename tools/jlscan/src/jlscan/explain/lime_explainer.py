"""Explicabilidad local con LIME e importancias globales del modelo (T5.3).

LIME perturba solo la columna ``text`` (quita tokens de código) y mantiene fijos los metadatos
del fragmento; ``classifier_fn`` pasa los textos perturbados por el pipeline y el modelo del
bundle, de modo que se explica exactamente lo que el escáner predice. No reentrena nada.

* ``target="e1"``       → probabilidad de «vulnerable» (Etapa 1).
* ``target="A05:2025"`` → probabilidad de esa categoría (Etapa 2, OneVsRest).

Complemento barato: ``global_importances`` lee los coeficientes de la regresión logística.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np
import pandas as pd
from lime.lime_text import LimeTextExplainer

from jlscan.features.normalize import normalize_metadata
from jlscan.model.bundle import Bundle, load_bundle

__all__ = [
    "SEED",
    "SPLIT_EXPRESSION",
    "Explanation",
    "make_classifier_fn",
    "explain_fragment",
    "global_importances",
]

SEED = 42
# Separadores entre «palabras» de código: todo lo que no sea identificador, ``$`` o ``@``
# (conserva ``@PreAuthorize`` y ``executeQuery`` como un único token LIME).
SPLIT_EXPRESSION = r"[^\w$@]+"
E1 = "e1"


@dataclass(frozen=True)
class Explanation:
    """Resultado de explicar un fragmento para un objetivo (E1 o una categoría)."""

    target: str
    p_original: float  # probabilidad del modelo sobre el texto sin perturbar
    p_local: float  # predicción del modelo lineal local de LIME (fidelidad)
    r2: float  # R² del modelo local sobre las muestras perturbadas
    weights: list[tuple[str, float]] = field(default_factory=list)  # (token, peso) por |peso|
    html: str = ""

    def top(self, positive: bool = True, n: int = 5) -> list[tuple[str, float]]:
        """Tokens que más empujan hacia (``positive``) o contra el objetivo."""
        sel = [w for w in self.weights if (w[1] > 0) == positive]
        return sel[:n]


def _meta_row(row: pd.Series | dict) -> pd.DataFrame:
    return normalize_metadata(pd.DataFrame([dict(row)]))


def make_classifier_fn(
    bundle: Bundle, row: pd.Series | dict, target: str = E1
) -> Callable[[list[str]], np.ndarray]:
    """``classifier_fn`` de LIME: textos perturbados → ``(n, 2)`` con ``[1-p, p]``.

    Los metadatos (``language``, ``fragment_kind``, ``config_type``, ``framework``) se fijan a los
    del fragmento original.
    """
    if target != E1 and target not in bundle.labels:
        raise ValueError(f"Objetivo desconocido: {target!r}. Usa 'e1' o una de {bundle.labels}")
    meta = _meta_row(row).iloc[0]
    col = None if target == E1 else bundle.labels.index(target)

    def fn(texts: list[str]) -> np.ndarray:
        frame = pd.DataFrame([meta.to_dict()] * len(texts))
        frame["text"] = [str(t) for t in texts]
        x = bundle.pipeline.transform(frame)
        if col is None:
            p = bundle.model_e1.predict_proba(x)[:, 1]
        else:
            p = bundle.model_e2.predict_proba(x)[:, col]
        return np.column_stack([1.0 - p, p])

    return fn


def explain_fragment(
    row: pd.Series | dict,
    target: str = E1,
    bundle: Bundle | None = None,
    num_features: int = 10,
    num_samples: int = 800,
    seed: int = SEED,
    html_path: Path | None = None,
) -> Explanation:
    """Explica con LIME la predicción del bundle sobre un fragmento (``row['text']``)."""
    b = bundle or load_bundle()
    text = str(row["text"]) if "text" in row else ""
    fn = make_classifier_fn(b, row, target)
    explainer = LimeTextExplainer(
        class_names=["no_vulnerable", target if target != E1 else "vulnerable"],
        split_expression=SPLIT_EXPRESSION,
        bow=True,
        random_state=seed,
    )
    exp = explainer.explain_instance(
        text, fn, labels=(1,), num_features=num_features, num_samples=num_samples
    )
    weights = sorted(exp.as_list(label=1), key=lambda w: -abs(w[1]))
    html = exp.as_html(labels=(1,))
    if html_path is not None:
        html_path.parent.mkdir(parents=True, exist_ok=True)
        html_path.write_text(html, encoding="utf-8")
    return Explanation(
        target=target,
        p_original=float(fn([text])[0, 1]),
        p_local=float(exp.local_pred[0]) if np.ndim(exp.local_pred) else float(exp.local_pred),
        r2=float(exp.score),
        weights=[(t, float(w)) for t, w in weights],
        html=html,
    )


def global_importances(bundle: Bundle | None = None, top: int = 15) -> pd.DataFrame:
    """Coeficientes de la LR por característica (Etapa 1 y cada categoría de la Etapa 2).

    Devuelve ``objetivo, signo, feature, bloque, coef`` con las ``top`` mayores positivas y
    ``top`` mayores negativas por objetivo.
    """
    b = bundle or load_bundle()
    names = np.asarray(b.pipeline.get_feature_names_out(), dtype=str)
    coefs = {E1: b.model_e1.coef_.ravel()}
    for cat, est in zip(b.labels, b.model_e2.estimators_, strict=True):
        coefs[cat] = est.coef_.ravel()
    rows: list[dict[str, object]] = []
    for target, c in coefs.items():
        order = np.argsort(c)
        for sign, idx in (("+", order[::-1][:top]), ("-", order[:top])):
            for i in idx:
                block, _, feat = names[i].partition("__")
                rows.append(
                    {
                        "objetivo": target,
                        "signo": sign,
                        "feature": feat,
                        "bloque": block,
                        "coef": round(float(c[i]), 4),
                    }
                )
    return pd.DataFrame(rows)
