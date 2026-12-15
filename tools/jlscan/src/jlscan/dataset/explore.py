"""Utilidades de análisis exploratorio (fase Explore) sobre ``data/processed/dataset.csv``.

Todo lo que el notebook 02 muestra se calcula aquí para poder probarlo. Los patrones de
``EXPLORE_PATTERNS`` son **solo descriptivos** (¿qué tan frecuente es cada familia de señal en
cada clase?): no asignan categorías OWASP. Las señales reales para el modelo son de la Fase 3.
"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

import pandas as pd

TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,}")

# Familias de patrones para explorar su prevalencia por clase (sugeridas por el enunciado).
EXPLORE_PATTERNS: dict[str, re.Pattern[str]] = {
    "consulta SQL dinámica": re.compile(
        r"(?i)\b(select|insert|update|delete)\b.{0,80}(\+|%s|\$\{|f\"|f')|executeQuery|createStatement|\.raw\("
    ),
    "autenticación/autorización": re.compile(
        r"(?i)(authenticat|authoriz|@PreAuthorize|@Secured|@UseGuards|login|password|session|jwt|bearer)"
    ),
    "validación de entrada": re.compile(
        r"(?i)(valid|sanitiz|escape|@Valid|class-validator|pydantic|isinstance|regex|matches\()"
    ),
    "criptografía": re.compile(
        r"(?i)(md5|sha-?1|sha-?256|aes|des\b|cipher|MessageDigest|hashlib|bcrypt|crypto|SecureRandom|random\.)"
    ),
    "manejo de errores": re.compile(
        r"(?i)(try\b|catch|except|finally|throw|raise|printStackTrace|traceback)"
    ),
    "ejecución/archivos": re.compile(
        r"(?i)(Runtime\.getRuntime|ProcessBuilder|subprocess|os\.system|child_process|exec\(|eval\(|FileInputStream|open\()"
    ),
    "credenciales/tokens": re.compile(
        r"(?i)(secret|api[_-]?key|token|passwd|password\s*[=:]|credential)"
    ),
    "rutas REST": re.compile(
        r"(?i)(@(Get|Post|Put|Delete|Patch)Mapping|@RequestMapping|@(Get|Post|Put|Delete|Patch)\(|"
        r"@app\.(get|post|put|delete)|@router\.|app\.(get|post|put|delete)\(|\bpaths?:)"
    ),
    "config de seguridad": re.compile(
        r"(?i)(cors|csrf|debug|ssl|tls|https?://|0\.0\.0\.0|privileged|allowedOrigins|expose)"
    ),
}

STOP_TOKENS = frozenset(
    "the and for with this that from not null true false none self return new void public private "
    "static final import class def string int var let const else elif while try catch "
    "except".split()
)


def load_dataset(path: Path) -> pd.DataFrame:
    """Carga el dataset procesado y añade columnas derivadas de longitud y clase."""
    df = pd.read_csv(path)
    df["clase"] = df["is_vulnerable"].map({0: "no vulnerable", 1: "vulnerable"})
    df["n_lineas"] = df["text"].str.count("\n") + 1
    df["n_chars"] = df["text"].str.len()
    df["n_tokens"] = df["text"].map(lambda t: len(TOKEN_RE.findall(t)))
    return df


def explode_categories(df: pd.DataFrame, column: str) -> pd.DataFrame:
    """Una fila por (fragmento, categoría) para columnas separadas por ``;``."""
    sub = df.dropna(subset=[column]).copy()
    sub[column] = sub[column].str.split(";")
    return sub.explode(column).assign(**{column: lambda x: x[column].str.strip()})


def category_support(df: pd.DataFrame, column: str) -> pd.DataFrame:
    """Soporte (total y por partición) de cada categoría; ordenado de mayor a menor."""
    ex = explode_categories(df, column)
    table = ex.groupby([column, "split"]).size().unstack(fill_value=0)
    for split in ("train", "val", "test"):
        if split not in table:
            table[split] = 0
    table = table[["train", "val", "test"]]
    table["total"] = table.sum(axis=1)
    table["lenguajes"] = ex.groupby(column)["language"].nunique()
    table["fuentes"] = ex.groupby(column)["source"].nunique()
    return table.sort_values("total", ascending=False)


def imbalance_ratio(counts: pd.Series) -> float:
    """Razón entre la clase mayoritaria y la minoritaria (solo conteos > 0)."""
    positive = counts[counts > 0]
    return float(positive.max() / positive.min()) if len(positive) else float("nan")


def length_summary(df: pd.DataFrame) -> pd.DataFrame:
    """Estadísticos de longitud (líneas, caracteres, tokens) por clase."""
    cols = ["n_lineas", "n_chars", "n_tokens"]
    return df.groupby("clase")[cols].describe(percentiles=[0.5, 0.95]).T.round(1)


def pattern_prevalence(df: pd.DataFrame, group: str = "clase") -> pd.DataFrame:
    """Porcentaje de fragmentos de cada grupo que contiene cada familia de patrón."""
    rows = {
        name: df["text"].map(lambda t, rx=rx: bool(rx.search(t))).groupby(df[group]).mean() * 100
        for name, rx in EXPLORE_PATTERNS.items()
    }
    return pd.DataFrame(rows).T.round(1)


def top_tokens(df: pd.DataFrame, n: int = 15, min_df: int = 15) -> pd.DataFrame:
    """Tokens con mayor razón de frecuencia documental vulnerable/no vulnerable (y viceversa).

    Se usa frecuencia documental (fragmentos que contienen el token) con suavizado +1.
    """
    docs = {
        0: [set(TOKEN_RE.findall(t)) - STOP_TOKENS for t in df.loc[df.is_vulnerable == 0, "text"]],
        1: [set(TOKEN_RE.findall(t)) - STOP_TOKENS for t in df.loc[df.is_vulnerable == 1, "text"]],
    }
    freq = {k: Counter(tok for d in v for tok in d) for k, v in docs.items()}
    n0, n1 = len(docs[0]), len(docs[1])
    rows = []
    for tok in set(freq[0]) | set(freq[1]):
        a, b = freq[1][tok], freq[0][tok]
        if a + b < min_df:
            continue
        rows.append(
            {
                "token": tok,
                "df_vuln": a,
                "df_no_vuln": b,
                "razon": ((a + 1) / (n1 + 2)) / ((b + 1) / (n0 + 2)),
            }
        )
    out = pd.DataFrame(rows).sort_values("razon", ascending=False)
    return pd.concat(
        [out.head(n).assign(sesgo="vulnerable"), out.tail(n).assign(sesgo="no vulnerable")]
    )


def quality_report(df: pd.DataFrame, inconsistencies: pd.DataFrame | None = None) -> dict[str, int]:
    """Comprobaciones de calidad: duplicados, faltantes e incoherencias de etiquetas."""
    vuln = df["is_vulnerable"] == 1
    return {
        "registros": len(df),
        "id_duplicados": int(df["id"].duplicated().sum()),
        "norm_hash_duplicados": int(df["norm_hash"].duplicated().sum()),
        "texto_exacto_duplicado": int(df["text"].duplicated().sum()),
        "texto_vacio": int((df["text"].str.strip() == "").sum()),
        "procedencia_incompleta": int(
            df[["source", "source_project", "source_url", "file_path", "label_origin"]]
            .isna()
            .any(axis=1)
            .sum()
        ),
        "no_vulnerable_con_categoria": int(
            (~vuln & df[["cwe", "owasp2025", "api2023"]].notna().any(axis=1)).sum()
        ),
        "vulnerable_sin_cwe": int((vuln & df["cwe"].isna()).sum()),
        "vulnerable_sin_owasp2025": int((vuln & df["owasp2025"].isna()).sum()),
        "lineas_invalidas": int((df["end_line"] < df["start_line"]).sum()),
        "descartados_por_conflicto": 0 if inconsistencies is None else len(inconsistencies),
    }


def cooccurrence(df: pd.DataFrame) -> pd.DataFrame:
    """Matriz Top 10:2025 × API 2023 (fragmentos con ambas etiquetas)."""
    both = df.dropna(subset=["owasp2025", "api2023"])
    pairs = explode_categories(explode_categories(both, "owasp2025"), "api2023")
    return pd.crosstab(pairs["owasp2025"], pairs["api2023"])


MIN_TRAIN_SUPPORT = 15  # mismo umbral por defecto que ARQUITECTURA §2 (Etapa 2)
MIN_EVAL_SUPPORT = 1  # al menos un ejemplo en val y en test para poder medir
LOW_SUPPORT_TOTAL = 30  # por debajo se advierte «soporte limitado»


def evaluability(
    support: pd.DataFrame,
    min_train: int = MIN_TRAIN_SUPPORT,
    min_eval: int = MIN_EVAL_SUPPORT,
    low_total: int = LOW_SUPPORT_TOTAL,
) -> pd.DataFrame:
    """Decide por categoría si es ``evaluada`` o ``no evaluada`` según su soporte.

    Evaluada = ≥ ``min_train`` ejemplos en train y ≥ ``min_eval`` en val y test.
    Se añade ``advertencia`` («soporte limitado») si el total es < ``low_total`` y
    ``motivo`` con la regla incumplida para las no evaluadas.
    """
    out = support.copy()
    ok = (out["train"] >= min_train) & (out["val"] >= min_eval) & (out["test"] >= min_eval)
    out["estado"] = ok.map({True: "evaluada", False: "no evaluada"})

    def reason(row: pd.Series) -> str:
        if row["estado"] == "evaluada":
            return ""
        parts = []
        if row["train"] < min_train:
            parts.append(f"train={row['train']} < {min_train}")
        if row["val"] < min_eval:
            parts.append("sin ejemplos en val")
        if row["test"] < min_eval:
            parts.append("sin ejemplos en test")
        return "; ".join(parts)

    out["motivo"] = out.apply(reason, axis=1)
    out["advertencia"] = ((out["estado"] == "evaluada") & (out["total"] < low_total)).map(
        {True: "soporte limitado", False: ""}
    )
    return out
