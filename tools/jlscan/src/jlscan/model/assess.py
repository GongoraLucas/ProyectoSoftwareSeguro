"""Análisis de errores, sobreajuste y ablación del modelo (T5.2).

Todo parte del bundle ya entrenado: aquí **no se eligen** hiperparámetros ni umbrales del modelo
final con test. Las variantes de la ablación sí se reajustan en train (cada una con su propio τ1 en
val) para medir cuánto aporta cada bloque de características; test solo se reporta.
"""

from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.base import clone
from sklearn.metrics import average_precision_score, f1_score, precision_score, recall_score

from jlscan.features.handcrafted import signal_matrix
from jlscan.features.normalize import normalize_metadata
from jlscan.model.bundle import Bundle
from jlscan.model.thresholds import choose_tau1, choose_tau2
from jlscan.model.train import SEED, build_label_matrix

__all__ = [
    "block_indices",
    "error_table",
    "error_rates",
    "split_metrics",
    "learning_curve",
    "ablation",
    "rule_baseline",
]


# Señales «de riesgo» (excluye mitigaciones, contexto y métricas) para la línea base de reglas.
ATTACK_SIGNALS = frozenset(
    "sql_concat nosql_operator_injection command_exec ldap_xpath_query html_output_unescaped "
    "path_from_input route_without_auth csrf_or_cors_disabled mass_assignment weak_hash "
    "weak_cipher "
    "insecure_random tls_verification_disabled empty_catch bare_except_pass catch_empty_block "
    "stacktrace_exposed logging_sensitive debug_enabled cors_wildcard actuator_exposed "
    "container_privileged db_port_exposed unpinned_version http_plain_endpoint hardcoded_secret "
    "default_credentials jwt_unverified listing_without_limit sensitive_data_in_response "
    "url_from_user_input unsafe_deserialization xxe_parser".split()
)


def block_indices(bundle: Bundle) -> dict[str, np.ndarray]:
    """Índices de columnas por bloque (``tfidf``, ``signals``, ``meta``) de la matriz."""
    names = np.asarray(bundle.pipeline.get_feature_names_out(), dtype=str)
    blocks = np.array([n.split("__", 1)[0] for n in names])
    return {b: np.where(blocks == b)[0] for b in dict.fromkeys(blocks)}


def _snippet(text: str, max_lines: int = 4, width: int = 110) -> str:
    lines = [ln.strip() for ln in str(text).splitlines() if ln.strip()]
    return " ⏎ ".join(ln[:width] for ln in lines[:max_lines])


def error_table(df: pd.DataFrame, p_vuln: np.ndarray, tau1: float) -> pd.DataFrame:
    """Todas las filas mal clasificadas por la Etapa 1 (FP/FN) con contexto para analizarlas."""
    d = df.reset_index(drop=True)
    norm = normalize_metadata(d)
    sig = signal_matrix(norm["text"], norm["language"])
    pred = (np.asarray(p_vuln) >= tau1).astype(int)
    y = d["is_vulnerable"].to_numpy()
    kind = np.where((pred == 1) & (y == 0), "FP", np.where((pred == 0) & (y == 1), "FN", "OK"))
    out = pd.DataFrame(
        {
            "id": d["id"],
            "tipo": kind,
            "p_vuln": np.round(p_vuln, 4),
            "source": d["source"],
            "label_origin": d["label_origin"],
            "language": d["language"],
            "cwe": d["cwe"],
            "owasp2025": d["owasp2025"],
            "api2023": d["api2023"],
            "n_lineas": d["text"].str.count("\n") + 1,
            "senales_activas": sig.gt(0).sum(axis=1).to_numpy(),
            "senales": [", ".join(sig.columns[row > 0][:6]) for row in sig.to_numpy()],
            "fragmento": [_snippet(t) for t in d["text"]],
        }
    )
    return out[out["tipo"] != "OK"].reset_index(drop=True)


def error_rates(df: pd.DataFrame, p_vuln: np.ndarray, tau1: float, by: str) -> pd.DataFrame:
    """FP, FN y tasa de error por valor de la columna ``by`` (fuente, lenguaje, origen…)."""
    pred = (np.asarray(p_vuln) >= tau1).astype(int)
    y = df["is_vulnerable"].to_numpy()
    g = pd.DataFrame(
        {
            by: df[by].fillna("(sin dato)").to_numpy(),
            "fp": (pred == 1) & (y == 0),
            "fn": (pred == 0) & (y == 1),
        }
    )
    agg = g.groupby(by).agg(n=("fp", "size"), fp=("fp", "sum"), fn=("fn", "sum")).reset_index()
    agg["tasa_error"] = ((agg["fp"] + agg["fn"]) / agg["n"]).round(4)
    return agg.sort_values("tasa_error", ascending=False).reset_index(drop=True)


def _e1(y: np.ndarray, p: np.ndarray, tau: float) -> dict[str, float]:
    pred = (p >= tau).astype(int)
    return {
        "precision": round(float(precision_score(y, pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y, pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y, pred, zero_division=0)), 4),
        "pr_auc": round(float(average_precision_score(y, p)), 4),
    }


def split_metrics(bundle: Bundle, splits: dict[str, pd.DataFrame]) -> pd.DataFrame:
    """Métricas del modelo del bundle (τ1/τ2 guardados) en train, val y test, lado a lado."""
    rows = []
    cats = bundle.labels
    tau2 = np.array([bundle.tau2[c] for c in cats])
    for name, df in splits.items():
        x = bundle.pipeline.transform(df)
        y = df["is_vulnerable"].to_numpy()
        row: dict[str, object] = {"split": name, "n": len(df)}
        row.update(_e1(y, bundle.model_e1.predict_proba(x)[:, 1], bundle.tau1))
        y2, mask = build_label_matrix(df, cats)
        pred2 = (bundle.model_e2.predict_proba(x[mask]) >= tau2).astype(int)
        row["e2_f1_macro"] = round(
            float(f1_score(y2[mask], pred2, average="macro", zero_division=0)), 4
        )
        row["e2_f1_micro"] = round(
            float(f1_score(y2[mask], pred2, average="micro", zero_division=0)), 4
        )
        rows.append(row)
    return pd.DataFrame(rows)


def learning_curve(
    bundle: Bundle,
    train: pd.DataFrame,
    val: pd.DataFrame,
    fractions: tuple[float, ...] = (0.1, 0.2, 0.4, 0.6, 0.8, 1.0),
    repeats: int = 3,
) -> pd.DataFrame:
    """Curva de aprendizaje de la Etapa 1: F1 en train y val según la fracción de train usada.

    Se submuestrean **grupos** (``group_id``), no filas, para respetar la regla anti-fuga. El
    pipeline de características ya está ajustado con todo train (vocabulario fijo); solo se
    reajusta el clasificador. Se usa τ1 del bundle para todas las fracciones.
    """
    x_tr, x_val = bundle.pipeline.transform(train), bundle.pipeline.transform(val)
    y_tr, y_val = train["is_vulnerable"].to_numpy(), val["is_vulnerable"].to_numpy()
    groups = train["group_id"].to_numpy()
    uniq = np.unique(groups)
    rows = []
    for frac in fractions:
        for r in range(repeats if frac < 1.0 else 1):
            rng = np.random.default_rng(SEED + r)
            chosen = rng.choice(uniq, size=max(int(round(len(uniq) * frac)), 2), replace=False)
            m = np.isin(groups, chosen)
            if len(np.unique(y_tr[m])) < 2:
                continue
            clf = clone(bundle.model_e1).fit(x_tr[m], y_tr[m])
            rows.append(
                {
                    "fraction": frac,
                    "rep": r,
                    "n_train": int(m.sum()),
                    "f1_train": _e1(y_tr[m], clf.predict_proba(x_tr[m])[:, 1], bundle.tau1)["f1"],
                    "f1_val": _e1(y_val, clf.predict_proba(x_val)[:, 1], bundle.tau1)["f1"],
                }
            )
    raw = pd.DataFrame(rows)
    return (
        raw.groupby("fraction")
        .agg(
            n_train=("n_train", "mean"),
            f1_train=("f1_train", "mean"),
            f1_train_std=("f1_train", "std"),
            f1_val=("f1_val", "mean"),
            f1_val_std=("f1_val", "std"),
        )
        .round(4)
        .fillna(0.0)
        .reset_index()
    )


def rule_baseline(df: pd.DataFrame, min_signals: int = 1) -> dict[str, float]:
    """Línea base **solo reglas**: vulnerable si se activa ≥ ``min_signals`` señales de ataque.

    Solo sirve como comparación en la ablación; la herramienta nunca decide así (regla 2). Las
    señales de mitigación o contexto no cuentan (ver ``ATTACK_SIGNALS``).
    """
    d = normalize_metadata(df)
    sig = signal_matrix(d["text"], d["language"])
    attack = [c for c in sig.columns if c in ATTACK_SIGNALS]
    score = (sig[attack] > 0).sum(axis=1).to_numpy()
    y = df["is_vulnerable"].to_numpy()
    return _e1(y, score.astype(float), float(min_signals))


def ablation(
    bundle: Bundle, train: pd.DataFrame, val: pd.DataFrame, test: pd.DataFrame
) -> pd.DataFrame:
    """Ablación: solo señales / solo TF-IDF / solo metadatos / combinado (Etapas 1 y 2).

    Cada variante reajusta la misma LR del bundle sobre sus columnas, fija τ1/τ2 **en val** y se
    reporta en test. La fila ``solo_reglas`` usa únicamente las señales sin aprendizaje.
    """
    blocks = block_indices(bundle)
    variants = {
        "solo_señales": blocks["signals"],
        "solo_tfidf": blocks["tfidf"],
        "solo_metadatos": blocks["meta"],
        "combinado": np.concatenate(list(blocks.values())),
    }
    x = {k: bundle.pipeline.transform(df) for k, df in (("tr", train), ("val", val), ("te", test))}
    cats = bundle.labels
    y2 = {k: build_label_matrix(df, cats) for k, df in (("tr", train), ("val", val), ("te", test))}
    ys = {
        k: df["is_vulnerable"].to_numpy() for k, df in (("tr", train), ("val", val), ("te", test))
    }
    rows = []
    for name, cols in variants.items():
        xs = {k: v[:, cols] for k, v in x.items()}
        m1 = clone(bundle.model_e1).fit(xs["tr"], ys["tr"])
        tau1 = choose_tau1(ys["val"], m1.predict_proba(xs["val"])[:, 1])
        p_te = m1.predict_proba(xs["te"])[:, 1]
        row: dict[str, object] = {"variante": name, "n_features": len(cols), "tau1_val": tau1}
        row.update({f"e1_{k}": v for k, v in _e1(ys["te"], p_te, tau1).items()})
        m2 = clone(bundle.model_e2)
        (yt, mt), (yv, mv), (ye, me) = y2["tr"], y2["val"], y2["te"]
        m2.fit(xs["tr"][mt], yt[mt])
        tau2, _ = choose_tau2(yv[mv], m2.predict_proba(xs["val"][mv]), cats)
        pred = (m2.predict_proba(xs["te"][me]) >= np.array([tau2[c] for c in cats])).astype(int)
        row["e2_f1_macro"] = round(
            float(f1_score(ye[me], pred, average="macro", zero_division=0)), 4
        )
        row["e2_f1_micro"] = round(
            float(f1_score(ye[me], pred, average="micro", zero_division=0)), 4
        )
        rows.append(row)
    base = rule_baseline(test)
    rows.append(
        {
            "variante": "solo_reglas",
            "n_features": 0,
            "tau1_val": 1.0,
            **{f"e1_{k}": v for k, v in base.items()},
            "e2_f1_macro": np.nan,
            "e2_f1_micro": np.nan,
        }
    )
    return pd.DataFrame(rows)
