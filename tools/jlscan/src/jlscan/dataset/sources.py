"""Ingesta de Juliet (SARD) y de aplicaciones vulnerables documentadas (T1.4).

Fuentes y regla de etiquetado (``label_origin``):

- ``sard_manifest``: Juliet Java. ``bad*`` → vulnerable; ``good*`` → no vulnerable; el CWE sale
  del directorio ``juliet-cweNN``. Se **eliminan comentarios** (``POTENTIAL FLAW``/``FIX``) y se
  **neutralizan los nombres** ``bad*/good*``/``CWEn_...`` para que el texto no delate la etiqueta.
- ``documented_vuln``: solo lo que la documentación del propio proyecto señala:
  Juice Shop (``data/static/codefixes``: sin ``_correct`` = vulnerable, ``_correct`` = seguro;
  categoría de ``challenges.yml``), DVNA (``docs/solution/*.md``) y Vulpy (pares ``bad/`` ↔
  ``good/`` de la misma función).

La categoría documentada por el proyecto se guarda en ``source_category`` sin traducirla a OWASP
aquí: el mapeo es responsabilidad de T1.6 (``data/mappings``).
"""

from __future__ import annotations

import random
import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from jlscan.parsing.fragment import Fragment
from jlscan.parsing.segmenter import segment_source

SEED = 42
JULIET_CAP = 25  # tope por CWE × etiqueta
# CWE de Juliet relevantes para servicios web/API (subconjunto; ver docs/fuentes.md)
JULIET_CWES = (
    23,
    36,
    78,
    80,
    89,
    90,
    113,
    209,
    259,
    321,
    327,
    328,
    336,
    338,
    400,
    470,
    501,
    566,
    601,
    606,
    613,
    614,
    643,
)
JULIET_COMMIT = "8b5b9d6edf20482abef09bf9300600556ba4e4b0"
JULIET_URL = "https://github.com/UnitTestBot/juliet-java-test-suite"
JUICE_COMMIT = "bbcf269708853b5b0456566e66f812e9104117cc"
JUICE_URL = "https://github.com/juice-shop/juice-shop"
DVNA_COMMIT = "9ba473add536f66ac9007966acb2a775dd31277a"
DVNA_URL = "https://github.com/appsecco/dvna"
VULPY_COMMIT = "5249cc8b05a1c37f6b2f757b1cf16a509c327122"
VULPY_URL = "https://github.com/fportantier/vulpy"


@dataclass(frozen=True)
class Record:
    """Registro intermedio con procedencia completa y referencia a la documentación."""

    id: str
    text: str
    language: str
    fragment_kind: str
    is_vulnerable: int
    cwe: str
    source_category: str
    source: str
    source_project: str
    source_url: str
    source_version: str
    file_path: str
    start_line: int
    end_line: int
    label_origin: str
    doc_url: str


# --------------------------------------------------------------------------- utilidades


_COMMENTS = re.compile(
    r"""("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')|/\*.*?\*/|//[^\n]*""", re.DOTALL
)


def strip_java_comments(text: str) -> str:
    """Quita comentarios ``/* */`` y ``//`` respetando los literales de cadena."""
    out = _COMMENTS.sub(lambda m: m.group(1) or "", text)
    out = re.sub(r"[ \t]+\n", "\n", out)
    return re.sub(r"\n{3,}", "\n\n", out).strip("\n")


_NEUTRAL = re.compile(r"\b(?:bad|good)\w*|(?<=_)(?:bad|good)\w*", re.IGNORECASE)
_CWE_NAME = re.compile(r"\bCWE\d+_\w+")


def neutralize_names(text: str) -> str:
    """Neutraliza ``bad*``/``good*`` y nombres ``CWE<n>_...`` (evita fuga de etiqueta y de CWE)."""
    return _NEUTRAL.sub("process", _CWE_NAME.sub("Testcase", text))


# --------------------------------------------------------------------------- Juliet

_JULIET_METHOD = re.compile(r"^(bad|good(?:G2B|B2G)\d*)(Sink|Source)?$")


def juliet_label(method: str) -> int | None:
    """1 si el método es ``bad*``, 0 si es ``good*`` con cuerpo real, ``None`` si se descarta."""
    m = _JULIET_METHOD.match(method)
    if not m:
        return None  # `good()` solo despacha; `main`, helpers, etc.
    return 1 if m.group(1).startswith("bad") else 0


def juliet_records(root: Path, cwes: tuple[int, ...] = JULIET_CWES) -> list[Record]:
    """Extrae métodos ``bad*``/``good*`` de los CWE indicados bajo ``root`` (clon de Juliet)."""
    records: list[Record] = []
    for cwe in cwes:
        base = root / f"juliet-cwe{cwe}"
        for path in sorted(base.rglob("*.java")):
            src = path.read_text(encoding="utf-8", errors="replace")
            rel = path.relative_to(root).as_posix()
            group = path.parent.name  # sNN: subfamilia de Juliet (ver T1.7 para group_id)
            for frag in segment_source(src, "java", rel):
                method = frag.name.split("#")[0].split(".")[-1]
                label = juliet_label(method)
                if label is None or frag.unit != "function":
                    continue
                text = neutralize_names(strip_java_comments(frag.text))
                records.append(
                    Record(
                        id=f"juliet-java:{path.stem}:{method}",
                        text=text,
                        language="java",
                        fragment_kind="code",
                        is_vulnerable=label,
                        cwe=f"CWE-{cwe}" if label else "",
                        source_category=f"juliet-cwe{cwe}/{group}",
                        source="juliet-java",
                        source_project="juliet-java",
                        source_url=f"{JULIET_URL}/blob/{JULIET_COMMIT}/{rel}",
                        source_version=JULIET_COMMIT,
                        file_path=rel,
                        start_line=frag.start_line,
                        end_line=frag.end_line,
                        label_origin="sard_manifest",
                        doc_url="https://samate.nist.gov/SARD/test-suites/111",
                    )
                )
    return records


def cwe_of_juliet(record: Record) -> str:
    """CWE del directorio de Juliet (los negativos no llevan ``cwe`` en el registro)."""
    m = re.match(r"juliet-cwe(\d+)", record.source_category)
    return f"CWE-{m.group(1)}" if m else ""


def stratified_cap(records: list[Record], cap: int, key, seed: int = SEED) -> list[Record]:
    """Muestreo con tope ``cap`` por estrato (``key(record)``), determinista con ``seed``."""
    strata: dict = {}
    for r in records:
        strata.setdefault(key(r), []).append(r)
    rng = random.Random(seed)
    out: list[Record] = []
    for k in sorted(strata, key=str):
        items = sorted(strata[k], key=lambda r: r.id)
        rng.shuffle(items)
        out.extend(sorted(items[:cap], key=lambda r: r.id))
    return out


def juliet_sample(records: list[Record], cap: int = JULIET_CAP) -> list[Record]:
    """Tope por CWE del directorio × etiqueta."""
    return stratified_cap(records, cap, lambda r: (cwe_of_juliet(r), r.is_vulnerable))


# --------------------------------------------------------------------------- Juice Shop

_CODEFIX = re.compile(r"^(?P<key>\w+?)_(?P<n>\d+)(?P<ok>_correct)?\.(?P<ext>ts|js)$")


def juice_categories(challenges_yml: Path) -> dict[str, str]:
    """``key`` del reto → categoría documentada en ``challenges.yml``."""
    data = yaml.safe_load(challenges_yml.read_text(encoding="utf-8"))
    return {c["key"]: c["category"] for c in data if "key" in c and "category" in c}


def juice_records(root: Path) -> list[Record]:
    """Variantes de ``codefixes``: sin ``_correct`` = vulnerables, ``_correct`` = arreglo válido."""
    cats = juice_categories(root / "data" / "static" / "challenges.yml")
    lang = {"ts": "typescript", "js": "javascript"}
    records: list[Record] = []
    for path in sorted((root / "data" / "static" / "codefixes").iterdir()):
        m = _CODEFIX.match(path.name)
        if not m or m.group("key") not in cats:
            continue
        text = path.read_text(encoding="utf-8", errors="replace").strip("\n")
        rel = path.relative_to(root).as_posix()
        key = m.group("key")
        records.append(
            Record(
                id=f"juice-shop:{path.stem}",
                text=text,
                language=lang[m.group("ext")],
                fragment_kind="code",
                is_vulnerable=0 if m.group("ok") else 1,
                cwe="",
                source_category="" if m.group("ok") else cats[key],
                source="juice-shop",
                source_project=f"juice-shop/{key}",
                source_url=f"{JUICE_URL}/blob/{JUICE_COMMIT}/{rel}",
                source_version=JUICE_COMMIT,
                file_path=rel,
                start_line=1,
                end_line=len(text.splitlines()),
                label_origin="documented_vuln",
                doc_url=f"{JUICE_URL}/blob/{JUICE_COMMIT}/data/static/codefixes/{key}.info.yml",
            )
        )
    return records


# --------------------------------------------------------------------------- DVNA

_DVNA_SECTION = re.compile(r"^## (?P<title>.+)$", re.MULTILINE)
_DVNA_SNIPPET = re.compile(
    r"\*\*Vulnerable Code snippet\*\*\s*\n+\*(?P<file>[^*]+)\*\s*\n+```[^\n]*\n(?P<code>.*?)```",
    re.DOTALL,
)
_DVNA_CATEGORY = {
    "a1-injection": "A1:2017 Injection",
    "a2-broken-auth": "A2:2017 Broken Authentication",
    "a3-sensitive-data-exposure": "A3:2017 Sensitive Data Exposure",
    "a4-xxe": "A4:2017 XML External Entities",
    "a5-broken-access-control": "A5:2017 Broken Access Control",
    "a7-xss": "A7:2017 Cross-Site Scripting",
    "a8-insecure-deserialization": "A8:2017 Insecure Deserialization",
    "ax-unvalidated-redirects-and-forwards": "Unvalidated Redirects and Forwards",
}


def dvna_records(root: Path) -> list[Record]:
    """Localiza el fragmento (función) que contiene cada *Vulnerable Code snippet* de la guía."""
    records: list[Record] = []
    for md in sorted((root / "docs" / "solution").glob("*.md")):
        category = _DVNA_CATEGORY.get(md.stem)
        if category is None:
            continue
        text = md.read_text(encoding="utf-8")
        for n, m in enumerate(_DVNA_SNIPPET.finditer(text), 1):
            rel = m.group("file").strip().lstrip("/")
            target = _resolve_ci(root, rel)
            if target is None or target.suffix != ".js":
                continue  # vistas .ejs: lenguaje no soportado
            rel = target.relative_to(root).as_posix()
            lines = [
                ln.strip() for ln in m.group("code").splitlines() if ln.strip() not in ("", "...")
            ]
            if not lines:
                continue
            src = target.read_text(encoding="utf-8", errors="replace")
            frag = _enclosing_fragment(src, rel, lines)
            if frag is None:
                continue
            records.append(
                Record(
                    id=f"dvna:{md.stem}:{n}",
                    text=frag.text,
                    language="javascript",
                    fragment_kind="code",
                    is_vulnerable=1,
                    cwe="",
                    source_category=category,
                    source="dvna",
                    source_project="dvna",
                    source_url=f"{DVNA_URL}/blob/{DVNA_COMMIT}/{rel}",
                    source_version=DVNA_COMMIT,
                    file_path=rel,
                    start_line=frag.start_line,
                    end_line=frag.end_line,
                    label_origin="documented_vuln",
                    doc_url=f"{DVNA_URL}/blob/{DVNA_COMMIT}/docs/solution/{md.name}",
                )
            )
    return records


def _resolve_ci(root: Path, rel: str) -> Path | None:
    """Resuelve ``rel`` ignorando mayúsculas (la guía escribe ``apphandler.js``)."""
    cur = root
    for part in Path(rel).parts:
        match = next((p for p in cur.iterdir() if p.name.lower() == part.lower()), None)
        if match is None:
            return None
        cur = match
    return cur if cur.is_file() else None


def _enclosing_fragment(source: str, file: str, snippet: list[str]) -> Fragment | None:
    """Función más pequeña que contiene alguna línea significativa del snippet.

    Se prueban las líneas en orden (la primera suele ser contexto como ``require``); si ninguna cae
    en una función se admite el tramo de módulo que la contiene.
    """
    lines = source.splitlines()
    frags = segment_source(source, "javascript", file)
    for funcs_only in (True, False):
        for raw in snippet:
            want = re.sub(r"\s+", "", raw)
            if len(want) < 8:
                continue
            hits = [i + 1 for i, ln in enumerate(lines) if re.sub(r"\s+", "", ln) == want]
            if not hits:
                continue
            cands = [
                f
                for f in frags
                if f.start_line <= hits[0] <= f.end_line
                and (f.unit == "function" or not funcs_only)
            ]
            if cands:
                return min(cands, key=lambda f: f.end_line - f.start_line)
    return None


# --------------------------------------------------------------------------- Vulpy


def _norm(text: str) -> str:
    return re.sub(r"\s+", "", re.sub(r"#[^\n]*", "", text))


def vulpy_records(root: Path) -> list[Record]:
    """Pares función ``bad/`` ↔ ``good/`` del mismo módulo y nombre cuyo cuerpo difiere."""
    records: list[Record] = []
    for bad_path in sorted((root / "bad").glob("*.py")):
        good_path = root / "good" / bad_path.name
        if not good_path.exists():
            continue
        funcs = {}
        for side, path in (("bad", bad_path), ("good", good_path)):
            rel = path.relative_to(root).as_posix()
            src = path.read_text(encoding="utf-8", errors="replace")
            funcs[side] = {
                f.name: (f, rel)
                for f in segment_source(src, "python", rel)
                if f.unit == "function" and "." not in f.name
            }
        for name in sorted(set(funcs["bad"]) & set(funcs["good"])):
            (bf, brel), (gf, grel) = funcs["bad"][name], funcs["good"][name]
            if _norm(bf.text) == _norm(gf.text):
                continue
            group = f"vulpy/{bad_path.stem}.{name}"
            for frag, rel, label, side in ((bf, brel, 1, "bad"), (gf, grel, 0, "good")):
                records.append(
                    Record(
                        id=f"vulpy:{side}:{bad_path.stem}.{name}",
                        text=frag.text,
                        language="python",
                        fragment_kind="code",
                        is_vulnerable=label,
                        cwe="",
                        source_category="" if not label else "unspecified",
                        source="vulpy",
                        source_project=group,
                        source_url=f"{VULPY_URL}/blob/{VULPY_COMMIT}/{rel}",
                        source_version=VULPY_COMMIT,
                        file_path=rel,
                        start_line=frag.start_line,
                        end_line=frag.end_line,
                        label_origin="documented_vuln",
                        doc_url=f"{VULPY_URL}/blob/{VULPY_COMMIT}/README.rst",
                    )
                )
    return records
