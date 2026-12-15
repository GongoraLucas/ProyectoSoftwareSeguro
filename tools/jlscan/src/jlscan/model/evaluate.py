"""Evaluación en test del modelo del bundle (T5.1).

Test se usa **una sola vez**, aquí, con los umbrales τ1/τ2 ya fijados en validación. Se evalúa:

* Etapa 1 aislada (binaria) con τ1.
* Etapa 2 aislada (multietiqueta) con τ2 sobre filas vulnerables con categoría evaluada.
* Cascada = lo que hace la herramienta (``predict``): E1 → E2 → abstención.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    hamming_loss,
    multilabel_confusion_matrix,
    precision_score,
    recall_score,
    roc_auc_score,
)

from jlscan.model.bundle import Bundle
from jlscan.model.predict import PENDIENTE_REVISION, SIN_HALLAZGO, predict
from jlscan.model.train import build_label_matrix

__all__ = ["stage1_metrics", "stage2_metrics", "cascade_metrics", "plot_confusions"]


def _prf(y: np.ndarray, pred: np.ndarray, **kw: object) -> dict[str, float]:
    return {
        "precision": round(float(precision_score(y, pred, zero_division=0, **kw)), 4),
        "recall": round(float(recall_score(y, pred, zero_division=0, **kw)), 4),
        "f1": round(float(f1_score(y, pred, zero_division=0, **kw)), 4),
    }


def stage1_metrics(bundle: Bundle, x: object, y: np.ndarray) -> dict[str, object]:
    """Métricas binarias con τ1, matriz de confusión [[TN, FP], [FN, TP]] y AUCs."""
    p = bundle.model_e1.predict_proba(x)[:, 1]
    pred = (p >= bundle.tau1).astype(int)
    cm = confusion_matrix(y, pred, labels=[0, 1])
    out: dict[str, object] = {
        "tau1": bundle.tau1,
        "n": int(len(y)),
        "n_vulnerable": int(y.sum()),
        **_prf(y, pred),
        "f1_macro": round(float(f1_score(y, pred, average="macro", zero_division=0)), 4),
        "accuracy": round(float((pred == y).mean()), 4),
        "roc_auc": round(float(roc_auc_score(y, p)), 4),
        "pr_auc": round(float(average_precision_score(y, p)), 4),
        "confusion_matrix": {
            "labels": ["no_vulnerable", "vulnerable"],
            "matrix": cm.tolist(),
            "tn": int(cm[0, 0]),
            "fp": int(cm[0, 1]),
            "fn": int(cm[1, 0]),
            "tp": int(cm[1, 1]),
        },
    }
    return out


def stage2_metrics(bundle: Bundle, x: object, df: pd.DataFrame) -> dict[str, object]:
    """Etapa 2 aislada con τ2 por categoría, sobre vulnerables con categoría evaluada."""
    cats = bundle.labels
    y, mask = build_label_matrix(df, cats)
    xs, ys = x[mask], y[mask]  # type: ignore[index]
    proba = bundle.model_e2.predict_proba(xs)
    pred = (proba >= np.array([bundle.tau2[c] for c in cats])).astype(int)
    mcm = multilabel_confusion_matrix(ys, pred)
    per_cat = {}
    for j, c in enumerate(cats):
        tn, fp, fn, tp = mcm[j].ravel()
        per_cat[c] = {
            "support": int(ys[:, j].sum()),
            "tau2": bundle.tau2[c],
            **_prf(ys[:, j], pred[:, j]),
            "tn": int(tn),
            "fp": int(fp),
            "fn": int(fn),
            "tp": int(tp),
        }
    return {
        "n": int(mask.sum()),
        "f1_macro": round(float(f1_score(ys, pred, average="macro", zero_division=0)), 4),
        "f1_micro": round(float(f1_score(ys, pred, average="micro", zero_division=0)), 4),
        "precision_macro": round(
            float(precision_score(ys, pred, average="macro", zero_division=0)), 4
        ),
        "recall_macro": round(float(recall_score(ys, pred, average="macro", zero_division=0)), 4),
        "precision_micro": round(
            float(precision_score(ys, pred, average="micro", zero_division=0)), 4
        ),
        "recall_micro": round(float(recall_score(ys, pred, average="micro", zero_division=0)), 4),
        "hamming_loss": round(float(hamming_loss(ys, pred)), 4),
        "exact_match": round(float((pred == ys).all(axis=1).mean()), 4),
        "per_category": per_cat,
    }


def cascade_metrics(bundle: Bundle, df: pd.DataFrame) -> dict[str, object]:
    """Métricas de la herramienta completa (``predict``) sobre todas las filas de test."""
    preds = predict(df, bundle)
    cats = bundle.labels
    y, mask = build_label_matrix(df, cats)
    pred = np.array([[int(c in p.labels) for c in cats] for p in preds], dtype=int)
    status = pd.Series([p.status for p in preds])
    is_v = df["is_vulnerable"].to_numpy() == 1
    flagged = (status != SIN_HALLAZGO).to_numpy()
    per_cat = {
        c: {"support": int(y[:, j].sum()), **_prf(y[:, j], pred[:, j])} for j, c in enumerate(cats)
    }
    hit = pred[mask].any(axis=1) & (y[mask] * pred[mask]).any(axis=1)
    return {
        "status_counts": {k: int(v) for k, v in status.value_counts().items()},
        "flagged_precision": round(float(is_v[flagged].mean()), 4) if flagged.any() else 0.0,
        "flagged_recall": round(float(flagged[is_v].mean()), 4),
        "pending_review_rate_on_flagged": round(
            float((status == PENDIENTE_REVISION).sum() / max(flagged.sum(), 1)), 4
        ),
        "f1_macro": round(float(f1_score(y, pred, average="macro", zero_division=0)), 4),
        "f1_micro": round(float(f1_score(y, pred, average="micro", zero_division=0)), 4),
        "hamming_loss": round(float(hamming_loss(y, pred)), 4),
        "category_hit_rate_on_labeled": round(float(hit.mean()), 4) if mask.any() else 0.0,
        "per_category": per_cat,
    }


def plot_confusions(s1: dict, s2: dict, directory: Path) -> list[Path]:
    """Guarda las figuras ``assess_confusion_e1/e2.png`` y ``assess_f1_categoria.png``."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    directory.mkdir(parents=True, exist_ok=True)
    paths = []

    cm = np.array(s1["confusion_matrix"]["matrix"])
    fig, ax = plt.subplots(figsize=(4.2, 3.8))
    ax.imshow(cm, cmap="Blues")
    for i in range(2):
        for j in range(2):
            ax.text(
                j,
                i,
                cm[i, j],
                ha="center",
                va="center",
                color="white" if cm[i, j] > cm.max() / 2 else "black",
                fontsize=13,
            )
    ax.set_xticks([0, 1], ["no vuln.", "vuln."])
    ax.set_yticks([0, 1], ["no vuln.", "vuln."])
    ax.set_xlabel("Predicho")
    ax.set_ylabel("Real")
    ax.set_title(f"Etapa 1 en test (τ1={s1['tau1']})")
    fig.tight_layout()
    p = directory / "assess_confusion_e1.png"
    fig.savefig(p, dpi=130)
    plt.close(fig)
    paths.append(p)

    cats = list(s2["per_category"])
    ncol = 5
    nrow = int(np.ceil(len(cats) / ncol))
    fig, axes = plt.subplots(nrow, ncol, figsize=(2.6 * ncol, 2.6 * nrow))
    for ax in np.atleast_1d(axes).ravel():
        ax.axis("off")
    for ax, c in zip(np.atleast_1d(axes).ravel(), cats, strict=False):
        d = s2["per_category"][c]
        m = np.array([[d["tn"], d["fp"]], [d["fn"], d["tp"]]])
        ax.axis("on")
        ax.imshow(m, cmap="Blues")
        for i in range(2):
            for j in range(2):
                ax.text(
                    j,
                    i,
                    m[i, j],
                    ha="center",
                    va="center",
                    color="white" if m[i, j] > m.max() / 2 else "black",
                )
        ax.set_xticks([0, 1], ["no", "sí"], fontsize=7)
        ax.set_yticks([0, 1], ["no", "sí"], fontsize=7)
        ax.set_title(f"{c} (n={d['support']})", fontsize=9)
    fig.suptitle("Etapa 2 en test: matriz por categoría (filas = real, columnas = predicho)")
    fig.tight_layout()
    p = directory / "assess_confusion_e2.png"
    fig.savefig(p, dpi=130)
    plt.close(fig)
    paths.append(p)

    fig, ax = plt.subplots(figsize=(7, 3.8))
    f1 = [s2["per_category"][c]["f1"] for c in cats]
    ax.bar(cats, f1, color="#3b6ea8")
    for i, (c, v) in enumerate(zip(cats, f1, strict=True)):
        ax.text(
            i, v + 0.01, f"{v:.2f}\nn={s2['per_category'][c]['support']}", ha="center", fontsize=7
        )
    ax.axhline(s2["f1_macro"], ls="--", color="gray", label=f"macro {s2['f1_macro']:.3f}")
    ax.set_ylim(0, 1.15)
    ax.set_ylabel("F1 (test)")
    ax.set_title("Etapa 2: F1 por categoría evaluada")
    ax.legend()
    fig.tight_layout()
    p = directory / "assess_f1_categoria.png"
    fig.savefig(p, dpi=130)
    plt.close(fig)
    paths.append(p)
    return paths
