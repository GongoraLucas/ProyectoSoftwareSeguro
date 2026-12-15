"""Comparación experimental de candidatos y selección justificada (T4.3).

Criterio de selección (fijado **antes** de mirar los números, por etapa):

1. Métrica principal en validación: F1 de la clase vulnerable (Etapa 1) o F1 macro (Etapa 2).
2. Empate si la diferencia con el mejor es ≤ ``TIE_TOLERANCE`` (0.01).
3. Entre empatados: menor desviación en CV agrupado (estabilidad); luego menor tiempo de
   inferencia por fragmento (costo).

Test no interviene en ninguna decisión.
"""

from __future__ import annotations

from pathlib import Path

import pandas as pd

__all__ = ["TIE_TOLERANCE", "build_comparison", "select_model", "plot_comparison"]

TIE_TOLERANCE = 0.01
_PRIMARY = {1: "val_f1", 2: "val_f1_macro"}


def build_comparison(stage1_csv: Path, stage2_csv: Path) -> pd.DataFrame:
    """Une las búsquedas de ambas etapas en una tabla larga (una fila por etapa × modelo)."""
    s1 = pd.read_csv(stage1_csv)
    s2 = pd.read_csv(stage2_csv)
    frames = []
    for stage, df in ((1, s1), (2, s2)):
        out = pd.DataFrame(
            {
                "stage": stage,
                "model": df["model"],
                "best_params": df["best_params"],
                "cv_mean": df["cv_mean"],
                "cv_std": df["cv_std"],
                "val_primary": df[_PRIMARY[stage]],
                "val_f1_macro": df["val_f1_macro"],
                "search_seconds": df["search_seconds"],
                "infer_ms_per_row": df["val_infer_ms_per_row"],
            }
        )
        frames.append(out)
    return pd.concat(frames, ignore_index=True)


def select_model(stage_df: pd.DataFrame, tol: float = TIE_TOLERANCE) -> tuple[str, str]:
    """Modelo elegido y motivo textual para una etapa, según el criterio del módulo."""
    best = stage_df["val_primary"].max()
    tied = stage_df[stage_df["val_primary"] >= best - tol]
    if len(tied) == 1:
        row = tied.iloc[0]
        return str(row["model"]), f"mayor métrica en validación ({row['val_primary']:.4f})"
    ordered = tied.sort_values(["cv_std", "infer_ms_per_row", "model"])
    row = ordered.iloc[0]
    names = ", ".join(tied["model"])
    return str(row["model"]), (
        f"empate técnico (≤ {tol}) entre {names}; gana por menor desviación en CV "
        f"({row['cv_std']:.4f}) y, de persistir, menor costo de inferencia"
    )


def plot_comparison(df: pd.DataFrame, path: Path) -> None:
    """Barras de validación y CV (media ± desv.) por etapa."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, axes = plt.subplots(1, 2, figsize=(10, 4), sharey=True)
    titles = {1: "Etapa 1 · binaria (F1 vulnerable)", 2: "Etapa 2 · multietiqueta (F1 macro)"}
    for ax, stage in zip(axes, (1, 2), strict=True):
        d = df[df["stage"] == stage].reset_index(drop=True)
        x = range(len(d))
        ax.bar(
            [i - 0.2 for i in x],
            d["cv_mean"],
            0.4,
            yerr=d["cv_std"],
            label="CV agrupado",
            color="#9ecae1",
            capsize=3,
        )
        ax.bar([i + 0.2 for i in x], d["val_primary"], 0.4, label="Validación", color="#3182bd")
        ax.set_xticks(list(x))
        ax.set_xticklabels(d["model"], rotation=15)
        ax.set_title(titles[stage])
        ax.set_ylim(0, 1)
    axes[0].set_ylabel("F1")
    axes[0].legend(loc="lower left")
    fig.tight_layout()
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path, dpi=130)
    plt.close(fig)
