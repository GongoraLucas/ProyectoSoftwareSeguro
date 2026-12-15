"""Ingesta de OWASP Benchmark (Java v1.2 y Python v0.1) con etiquetas de ``expectedresults``.

Cada caso se reduce al método que contiene el *sink* (``doPost`` en Java, ``*_post`` en Python);
los métodos ``doGet`` solo fijan cookies y no se etiquetan. El muestreo es estratificado por
CWE × etiqueta con tope por estrato, con semilla fija.
"""

from __future__ import annotations

import csv
import random
import re
import textwrap
from dataclasses import asdict, dataclass
from pathlib import Path

from jlscan.parsing.fragment import split_windows
from jlscan.parsing.segmenter import segment_source

SEED = 42
DEFAULT_CAP = 40  # tope de registros por estrato (CWE × etiqueta × fuente)
PROJECT_URLS = {
    "benchmark-java": "https://github.com/OWASP-Benchmark/BenchmarkJava",
    "benchmark-python": "https://github.com/OWASP-Benchmark/BenchmarkPython",
}
COMMITS = {
    "benchmark-java": "cf1a3e951c25e07dee587d5d6f5474f22f81928c",
    "benchmark-python": "f1291485808b66e20ddb6b01b10dc71b3df8c8ba",
}
LANG = {"benchmark-java": "java", "benchmark-python": "python"}
CSV_NAME = {
    "benchmark-java": "expectedresults-1.2.csv",
    "benchmark-python": "expectedresults-0.1.csv",
}
JAVA_DIR = Path("src/main/java/org/owasp/benchmark/testcode")
PY_DIR = Path("testcode")
_ID = re.compile(r"BenchmarkTest\d{5}")
_DEF_POST = re.compile(r"^(\s*)def \w+_post\(")


@dataclass(frozen=True)
class Expected:
    """Una fila de ``expectedresults``."""

    test: str
    category: str
    is_vulnerable: int
    cwe: str


@dataclass(frozen=True)
class Record:
    """Registro intermedio con procedencia completa."""

    id: str
    text: str
    language: str
    fragment_kind: str
    is_vulnerable: int
    cwe: str
    benchmark_category: str
    source: str
    source_project: str
    source_url: str
    source_version: str
    file_path: str
    start_line: int
    end_line: int
    label_origin: str


def read_expected(path: Path) -> list[Expected]:
    """Lee ``expectedresults-*.csv`` (ignora comentarios ``#``)."""
    rows: list[Expected] = []
    with path.open(encoding="utf-8") as fh:
        for raw in csv.reader(line for line in fh if not line.lstrip().startswith("#")):
            if len(raw) < 4 or not _ID.fullmatch(raw[0].strip()):
                continue
            rows.append(
                Expected(
                    raw[0].strip(),
                    raw[1].strip(),
                    1 if raw[2].strip().lower() == "true" else 0,
                    f"CWE-{raw[3].strip()}",
                )
            )
    return rows


def extract_java_sink(source: str, file: str) -> tuple[str, int, int] | None:
    """Devuelve ``(texto, inicio, fin)`` del método ``doPost`` (con anotaciones de clase aparte)."""
    for frag in segment_source(source, "java", file):
        if frag.name.split("#")[0] == "doPost":
            return frag.text, frag.start_line, frag.end_line
    return None


def extract_python_sink(source: str) -> tuple[str, int, int] | None:
    """Devuelve ``(texto, inicio, fin)`` de la función ``*_post`` (anidada en ``init``).

    Se delimita por indentación: ``ast`` falla con f-strings anidadas de Python 3.12.
    """
    lines = source.splitlines()
    for i, line in enumerate(lines):
        m = _DEF_POST.match(line)
        if not m:
            continue
        start = i
        while start > 0 and lines[start - 1].lstrip().startswith("@"):
            start -= 1
        end = i
        for j in range(i + 1, len(lines)):
            cur = lines[j]
            if cur.strip() and len(cur) - len(cur.lstrip()) <= len(m.group(1)):
                break
            if cur.strip():
                end = j
        return textwrap.dedent("\n".join(lines[start : end + 1])), start + 1, end + 1
    return None


def build_records(source_id: str, root: Path) -> list[Record]:
    """Construye registros para todos los casos de una fuente Benchmark en ``root``."""
    language = LANG[source_id]
    base = root / (JAVA_DIR if language == "java" else PY_DIR)
    ext = ".java" if language == "java" else ".py"
    records: list[Record] = []
    for exp in read_expected(root / CSV_NAME[source_id]):
        path = base / f"{exp.test}{ext}"
        if not path.exists():
            continue
        src = path.read_text(encoding="utf-8", errors="replace")
        rel = path.relative_to(root).as_posix()
        sink = extract_java_sink(src, rel) if language == "java" else extract_python_sink(src)
        if sink is None:
            continue
        text, start, end = sink
        for i, w in enumerate(split_windows_text(text, start)):
            records.append(
                Record(
                    id=f"{source_id}:{exp.test}" + (f"#{i + 1}" if i else ""),
                    text=w[0],
                    language=language,
                    fragment_kind="code",
                    is_vulnerable=exp.is_vulnerable,
                    cwe=exp.cwe,
                    benchmark_category=exp.category,
                    source=source_id,
                    source_project=source_id,
                    source_url=f"{PROJECT_URLS[source_id]}/blob/{COMMITS[source_id]}/{rel}",
                    source_version=COMMITS[source_id],
                    file_path=rel,
                    start_line=w[1],
                    end_line=w[2],
                    label_origin="benchmark_expected",
                )
            )
    return records


def split_windows_text(text: str, start: int) -> list[tuple[str, int, int]]:
    """Aplica el mismo troceo por ventanas que el segmentador (>200 líneas)."""
    from jlscan.parsing.fragment import Fragment

    n = len(text.splitlines())
    frag = Fragment("", start, start + n - 1, "", "code", text)
    return [(w.text, w.start_line, w.end_line) for w in split_windows(frag)]


def stratified_sample(
    records: list[Record], cap: int = DEFAULT_CAP, seed: int = SEED
) -> list[Record]:
    """Muestreo estratificado por fuente × CWE × etiqueta con tope ``cap`` por estrato."""
    strata: dict[tuple[str, str, int], list[Record]] = {}
    for r in records:
        strata.setdefault((r.source, r.cwe, r.is_vulnerable), []).append(r)
    rng = random.Random(seed)
    out: list[Record] = []
    for key in sorted(strata):
        items = sorted(strata[key], key=lambda r: r.id)
        rng.shuffle(items)
        out.extend(sorted(items[:cap], key=lambda r: r.id))
    return out


def write_csv(records: list[Record], path: Path) -> None:
    """Escribe el CSV intermedio."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if not records:
        raise ValueError("sin registros que escribir")
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(asdict(records[0])))
        writer.writeheader()
        writer.writerows(asdict(r) for r in records)
