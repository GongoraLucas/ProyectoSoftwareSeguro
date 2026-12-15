"""Unificación, deduplicación y partición del dataset (T1.7).

Reglas anti-fuga (AGENTS.md §2, reglas 7 y 8):

1. La deduplicación ocurre **antes** de partir.
2. La partición es **agrupada** (``group_id``): un mismo grupo nunca cruza particiones.
3. Semilla global 42; el reparto es determinista.
"""

from __future__ import annotations

import hashlib
import random
import re
from collections import Counter
from pathlib import Path

import pandas as pd

SEED = 42
SPLITS = ("train", "val", "test")
RATIOS = (0.70, 0.15, 0.15)

COLUMNS = [
    "id", "text", "language", "fragment_kind", "config_type", "framework", "is_vulnerable",
    "cwe", "owasp2025", "api2023", "source", "source_project", "source_url", "source_version",
    "file_path", "start_line", "end_line", "label_origin", "group_id", "norm_hash", "split",
]  # fmt: skip

# Prioridad al conservar un duplicado exacto: la fuente con etiqueta más fiable gana.
ORIGIN_PRIORITY = {
    "controlled_manual": 0,
    "documented_vuln": 1,
    "sard_manifest": 2,
    "benchmark_expected": 3,
}

# Categoría documentada por el proyecto → Top 10:2025. Solo equivalencias inequívocas por nombre;
# el resto queda sin categoría (la fila sirve a la Etapa 1, no a la Etapa 2). Ver D-12.
PROJECT_CATEGORY_TO_TOP10 = {
    "Injection": "A05:2025",
    "A1:2017 Injection": "A05:2025",
    "XSS": "A05:2025",
    "Broken Access Control": "A01:2025",
    "A5:2017 Broken Access Control": "A01:2025",
    "Broken Authentication": "A07:2025",
    "A2:2017 Broken Authentication": "A07:2025",
    "A8:2017 Insecure Deserialization": "A08:2025",
}

_CONFIG_LANGS = {"yaml", "json", "properties", "dockerfile", "xml", "gradle", "text"}
_HASH_COMMENTS = {"python", "yaml", "properties", "dockerfile", "gradle", "text"}
_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.S)
_LINE_SLASH = re.compile(r"(?<!:)//[^\n]*")
_LINE_HASH = re.compile(r"(?m)^\s*#[^\n]*|\s#\s[^\n]*")
_IDENT = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")
_STRING = re.compile(r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`")
_NUMBER = re.compile(r"\b\d+(?:\.\d+)?\b")
_KEYWORDS = frozenset(
    """abstract assert async await boolean break case catch class const continue def default del
    do elif else enum except export extends false final finally for from function if implements
    import in instanceof interface is lambda let new none null override package pass private
    protected public raise return static super switch this throw throws true try typeof var void
    while with yield""".split()
)  # fmt: skip


def strip_comments(text: str, language: str) -> str:
    """Quita comentarios de línea y de bloque según el lenguaje."""
    if language in _CONFIG_LANGS:
        return _LINE_HASH.sub("", text) if language in _HASH_COMMENTS else text
    text = _BLOCK_COMMENT.sub("", text)
    text = _LINE_SLASH.sub("", text)
    if language == "python":
        text = _LINE_HASH.sub("", text)
    return text


def norm_hash(text: str, language: str) -> str:
    """Hash de duplicados exactos: sin comentarios ni espacios; los literales se conservan.

    Un par vulnerable/seguro puede diferir solo en un literal (``"MD5"`` vs ``"SHA-256"``,
    ``include: "*"`` vs ``include: health``); abstraerlos destruiría el par (D-12). La
    similitud estructural se controla con ``family_hash`` en ``group_id``.
    """
    body = re.sub(r"\s+", "", strip_comments(text, language))
    return hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]


def family_hash(text: str, language: str) -> str:
    """Hash de familia estructural: literales e identificadores abstractos (plantillas)."""
    body = strip_comments(text, language)
    body = _STRING.sub("S", body)
    body = _NUMBER.sub("N", body)
    body = _IDENT.sub(lambda m: m.group(0) if m.group(0).lower() in _KEYWORDS else "I", body)
    body = re.sub(r"\s+", "", body)
    return hashlib.sha256(f"{language}:{body}".encode()).hexdigest()[:12]


def load_mappings(mappings_dir: Path) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    """CWE → lista de categorías Top 10:2025 y API 2023 (omite ``sin_mapeo``)."""
    top = pd.read_csv(mappings_dir / "cwe_owasp2025.csv", dtype=str).fillna("")
    api = pd.read_csv(mappings_dir / "cwe_api2023.csv", dtype=str).fillna("")

    def index(df: pd.DataFrame, col: str) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for cwe, code in zip(df["cwe"], df[col], strict=True):
            if code:
                out.setdefault(cwe, [])
                if code not in out[cwe]:
                    out[cwe].append(code)
        return out

    return index(top, "owasp2025"), index(api, "api2023")


def _blank(df: pd.DataFrame) -> pd.DataFrame:
    return df.fillna("").astype(object)


def unify(interim_dir: Path, mappings_dir: Path) -> pd.DataFrame:
    """Une las tres fuentes intermedias al esquema de ``dataset.csv`` (sin hash ni partición)."""
    top, api = load_mappings(mappings_dir)
    frames: list[pd.DataFrame] = []

    ctrl = _blank(pd.read_csv(interim_dir / "controlled_sample.csv"))
    ctrl = ctrl[ctrl["reviewed"].astype(str).str.lower() == "true"].copy()
    ctrl["group_id"] = "case:" + ctrl["case_id"].astype(str)
    frames.append(ctrl)

    for name in ("benchmark_sample.csv", "sources_sample.csv"):
        df = _blank(pd.read_csv(interim_dir / name))
        vuln = df["is_vulnerable"].astype(int) == 1
        df["owasp2025"] = ""
        df["api2023"] = ""
        df.loc[vuln, "owasp2025"] = df.loc[vuln, "cwe"].map(lambda c: ";".join(top.get(c, [])))
        df.loc[vuln, "api2023"] = df.loc[vuln, "cwe"].map(lambda c: ";".join(api.get(c, [])))
        if "source_category" in df.columns:
            doc = vuln & (df["label_origin"] == "documented_vuln") & (df["owasp2025"] == "")
            df.loc[doc, "owasp2025"] = df.loc[doc, "source_category"].map(
                lambda c: PROJECT_CATEGORY_TO_TOP10.get(c, "")
            )
        df["group_id"] = ""
        frames.append(df)

    out = pd.concat(frames, ignore_index=True)
    for col in COLUMNS:
        if col not in out.columns:
            out[col] = ""
    out["is_vulnerable"] = out["is_vulnerable"].astype(int)
    # Esquema: un registro no vulnerable no lleva CWE ni categorías.
    neg = out["is_vulnerable"] == 0
    out.loc[neg, ["cwe", "owasp2025", "api2023"]] = ""
    return out


def assign_groups(df: pd.DataFrame) -> pd.DataFrame:
    """``group_id``: caso (controlados), proyecto (apps documentadas) o familia (plantillas)."""
    df = df.copy()
    for i, row in df.iterrows():
        if row["group_id"]:
            continue
        origin = row["label_origin"]
        if origin == "documented_vuln":
            df.at[i, "group_id"] = "proj:" + str(row["source_project"]).split("/")[0]
        else:
            df.at[i, "group_id"] = "fam:" + family_hash(row["text"], row["language"])
    return df


def deduplicate(df: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Duplicados exactos por ``norm_hash``.

    Devuelve (dataset sin duplicados, tabla de inconsistencias). Si un hash tiene etiquetas de
    vulnerabilidad en conflicto se descartan todas las filas y se reportan.
    """
    df = df.copy()
    df["norm_hash"] = [
        norm_hash(t, lang) for t, lang in zip(df["text"], df["language"], strict=True)
    ]
    df["_prio"] = df["label_origin"].map(ORIGIN_PRIORITY).fillna(9)
    df = df.sort_values(["_prio", "id"], kind="stable")

    conflict = df.groupby("norm_hash")["is_vulnerable"].nunique() > 1
    bad_hashes = set(conflict[conflict].index)
    inconsistencies = df[df["norm_hash"].isin(bad_hashes)][
        ["norm_hash", "id", "is_vulnerable", "label_origin", "source_project"]
    ].copy()
    inconsistencies["motivo"] = "etiquetas en conflicto con el mismo norm_hash"

    clean = df[~df["norm_hash"].isin(bad_hashes)].drop_duplicates("norm_hash", keep="first")
    return clean.drop(columns="_prio").reset_index(drop=True), inconsistencies.reset_index(
        drop=True
    )


def split_groups(
    df: pd.DataFrame, seed: int = SEED, ratios: tuple[float, ...] = RATIOS
) -> dict[str, str]:
    """Reparto voraz de grupos en train/val/test.

    Balancea (a) el tamaño total, (b) la proporción vulnerable y (c) el tamaño por
    ``label_origin`` para que cada fuente tenga presencia en las tres particiones cuando sus
    grupos lo permiten. Un grupo nunca se divide.
    """
    n_splits = len(SPLITS)
    total = len(df)
    vuln_ratio = df["is_vulnerable"].mean()
    origin_total = df["label_origin"].value_counts().to_dict()
    # Un grupo pertenece a una sola fuente salvo colisiones de familia; se usa la más frecuente.
    stats = df.groupby("group_id").agg(
        size=("id", "size"),
        vuln=("is_vulnerable", "sum"),
        origin=("label_origin", lambda s: s.value_counts().index[0]),
    )
    items = [(g, int(r["size"]), int(r["vuln"]), r["origin"]) for g, r in stats.iterrows()]
    rng = random.Random(seed)
    rng.shuffle(items)
    items.sort(key=lambda t: -t[1])  # grupos grandes primero; sort estable conserva el barajado

    t_all = [total * r for r in ratios]
    count = [0.0] * n_splits
    vuln = [0.0] * n_splits
    by_origin = {o: [0.0] * n_splits for o in origin_total}
    assignment: dict[str, str] = {}
    for group, size, n_vuln, origin in items:
        best, best_cost = 0, float("inf")
        for k in range(n_splits):
            cost = 0.0
            for j in range(n_splits):
                add = j == k
                c = count[j] + (size if add else 0)
                v = vuln[j] + (n_vuln if add else 0)
                o = by_origin[origin][j] + (size if add else 0)
                t_o = origin_total[origin] * ratios[j]
                cost += ((c - t_all[j]) / t_all[j]) ** 2
                cost += ((v - t_all[j] * vuln_ratio) / max(t_all[j], 1.0)) ** 2
                cost += 2 * ((o - t_o) / max(t_o, 1.0)) ** 2
            if cost < best_cost:
                best, best_cost = k, cost
        count[best] += size
        vuln[best] += n_vuln
        by_origin[origin][best] += size
        assignment[group] = SPLITS[best]
    return assignment


def build(interim_dir: Path, mappings_dir: Path, seed: int = SEED) -> tuple[pd.DataFrame, dict]:
    """Pipeline completo: unir → agrupar → deduplicar → partir. Devuelve dataset e informe."""
    unified = unify(interim_dir, mappings_dir)
    grouped = assign_groups(unified)
    clean, inconsistencies = deduplicate(grouped)
    assignment = split_groups(clean, seed)
    clean["split"] = clean["group_id"].map(assignment)
    clean = clean.sort_values(["split", "id"], kind="stable").reset_index(drop=True)
    dataset = clean[COLUMNS]
    report = summarize(dataset, len(unified), inconsistencies)
    return dataset, {"report": report, "inconsistencies": inconsistencies}


def summarize(dataset: pd.DataFrame, n_before: int, inconsistencies: pd.DataFrame) -> dict:
    """Conteos para el informe de construcción (alimentan el notebook 01)."""

    def count(col: str, frame: pd.DataFrame = dataset) -> dict[str, int]:
        return {str(k): int(v) for k, v in Counter(frame[col]).most_common()}

    per_split = {}
    for s in SPLITS:
        part = dataset[dataset["split"] == s]
        per_split[s] = {
            "n": len(part),
            "vulnerable": int(part["is_vulnerable"].sum()),
            "no_vulnerable": int((part["is_vulnerable"] == 0).sum()),
            "groups": int(part["group_id"].nunique()),
            "language": count("language", part),
            "label_origin": count("label_origin", part),
        }
    return {
        "seed": SEED,
        "records_before_dedup": n_before,
        "records": len(dataset),
        "removed_duplicates_or_conflicts": n_before - len(dataset),
        "conflict_rows": len(inconsistencies),
        "vulnerable": int(dataset["is_vulnerable"].sum()),
        "no_vulnerable": int((dataset["is_vulnerable"] == 0).sum()),
        "groups": int(dataset["group_id"].nunique()),
        "language": count("language"),
        "label_origin": count("label_origin"),
        "source": count("source_project") if dataset["source_project"].nunique() < 20 else {},
        "vulnerable_without_owasp2025": int(
            ((dataset["is_vulnerable"] == 1) & (dataset["owasp2025"] == "")).sum()
        ),
        "splits": per_split,
    }
