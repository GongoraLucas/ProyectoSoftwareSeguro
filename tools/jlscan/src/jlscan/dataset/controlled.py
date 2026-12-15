"""Ingesta de los casos controlados propios (T1.5): pares vulnerable/seguro.

Disposición: ``data/controlled/<framework>/<case_id>/{case.yaml, vulnerable/, secure/}``.

Solo se etiquetan los fragmentos que ``case.yaml`` nombra en ``targets``; el resto del archivo
(imports, otros métodos) se descarta para no etiquetar a ciegas. El lado ``vulnerable`` lleva las
categorías del caso; el lado ``secure`` lleva ``is_vulnerable=0`` y categorías vacías.
Los casos son ``label_origin=controlled_manual`` y no entran al dataset final hasta que el
autor los marca ``reviewed: true`` (el filtrado lo hace T1.7).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from pathlib import Path

import yaml

from jlscan.catalog.loader import load_catalog
from jlscan.parsing.config_parser import parse_config
from jlscan.parsing.fragment import Fragment
from jlscan.parsing.languages import (
    config_type_for_path,
    detect_framework,
    language_for_path,
    read_text,
)
from jlscan.parsing.segmenter import segment_source

SIDES = ("vulnerable", "secure")
# Secretos permitidos en los casos (valores ficticios evidentes, ver AGENTS.md §8)
_FAKE_SECRET = re.compile(r"changeme|example|dummy|fake|not-a-real|placeholder|test", re.IGNORECASE)
_AWS_KEY = re.compile(r"AKIA[0-9A-Z]{16}")
_SECRET_ASSIGN = re.compile(
    r"(?i)(secret|password|passwd|token|api[_-]?key)\s*[:=]\s*['\"]([^'\"]{8,})['\"]"
)
_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")


class CaseError(ValueError):
    """Un caso controlado es inválido."""


@dataclass(frozen=True)
class Case:
    """Metadatos de un caso (``case.yaml``) y su ruta."""

    id: str
    path: Path
    framework: str
    title: str
    owasp2025: tuple[str, ...]
    api2023: tuple[str, ...]
    cwe: str
    justification: str
    targets: dict[str, tuple[str, ...]]
    reviewed: bool


@dataclass(frozen=True)
class ControlledRecord:
    """Registro intermedio de un fragmento de un caso controlado."""

    id: str
    text: str
    language: str
    fragment_kind: str
    config_type: str
    framework: str
    is_vulnerable: int
    cwe: str
    owasp2025: str
    api2023: str
    source: str
    source_project: str
    source_url: str
    source_version: str
    file_path: str
    start_line: int
    end_line: int
    label_origin: str
    case_id: str
    pair_role: str
    reviewed: bool
    label_note: str


def _codes() -> dict[str, set[str]]:
    out: dict[str, set[str]] = {"owasp2025": set(), "api2023": set()}
    for c in load_catalog():
        out[c.standard].add(c.code)
    return out


def load_case(case_dir: Path) -> Case:
    """Lee y valida ``case.yaml`` de ``case_dir`` (no mira aún los fragmentos)."""
    meta_path = case_dir / "case.yaml"
    if not meta_path.exists():
        raise CaseError(f"{case_dir}: falta case.yaml")
    meta = yaml.safe_load(meta_path.read_text(encoding="utf-8")) or {}
    cid = str(meta.get("id", ""))
    if cid != case_dir.name:
        raise CaseError(f"{case_dir}: id '{cid}' no coincide con el directorio")
    valid = _codes()
    owasp = tuple(meta.get("owasp2025") or ())
    api = tuple(meta.get("api2023") or ())
    if not owasp and not api:
        raise CaseError(f"{cid}: sin categoría OWASP ni API")
    for code in owasp:
        if code not in valid["owasp2025"]:
            raise CaseError(f"{cid}: categoría Top 10 desconocida {code}")
    for code in api:
        if code not in valid["api2023"]:
            raise CaseError(f"{cid}: categoría API desconocida {code}")
    if not str(meta.get("justification", "")).strip():
        raise CaseError(f"{cid}: falta justification")
    raw = meta.get("targets")
    if isinstance(raw, list):
        targets = {side: tuple(str(t) for t in raw) for side in SIDES}
    elif isinstance(raw, dict):
        targets = {side: tuple(str(t) for t in raw.get(side) or ()) for side in SIDES}
    else:
        raise CaseError(f"{cid}: targets debe ser lista o {{vulnerable, secure}}")
    if any(not targets[s] for s in SIDES):
        raise CaseError(f"{cid}: targets vacío")
    return Case(
        id=cid,
        path=case_dir,
        framework=str(meta.get("framework") or case_dir.parent.name),
        title=str(meta.get("title", "")),
        owasp2025=owasp,
        api2023=api,
        cwe=str(meta.get("cwe") or ""),
        justification=" ".join(str(meta["justification"]).split()),
        targets=targets,
        reviewed=bool(meta.get("reviewed", False)),
    )


def _fragments(side_dir: Path, rel_root: Path) -> list[Fragment]:
    out: list[Fragment] = []
    for path in sorted(p for p in side_dir.rglob("*") if p.is_file()):
        rel = path.relative_to(rel_root).as_posix()
        text = read_text(path)
        language = language_for_path(path)
        if language is not None:
            fw = detect_framework(language, text)
            for f in segment_source(text, language, rel):
                out.append(_with_framework(f, fw))
            continue
        config_type = config_type_for_path(path, text)
        if config_type is None:
            raise CaseError(f"{rel}: tipo de archivo no soportado")
        out.extend(parse_config(text, config_type, rel))
    return out


def _with_framework(fragment: Fragment, framework: str | None) -> Fragment:
    return replace(fragment, framework=fragment.framework or framework)


def _check_secrets(case: Case, text: str, where: str) -> None:
    if _AWS_KEY.search(text) or _PRIVATE_KEY.search(text):
        raise CaseError(f"{case.id}: {where} parece contener un secreto real")
    for m in _SECRET_ASSIGN.finditer(text):
        if not _FAKE_SECRET.search(m.group(2)):
            raise CaseError(f"{case.id}: {where} secreto no ficticio ({m.group(1)})")


def controlled_records(case: Case, source_version: str = "") -> list[ControlledRecord]:
    """Fragmentos etiquetados de un caso; valida targets, diferencia entre lados y secretos."""
    records: list[ControlledRecord] = []
    texts: dict[str, list[str]] = {}
    root = case.path.parent.parent  # data/controlled
    for side in SIDES:
        side_dir = case.path / side
        if not side_dir.is_dir():
            raise CaseError(f"{case.id}: falta el directorio {side}/")
        frags = _fragments(side_dir, root)
        texts[side] = []
        for target in case.targets[side]:
            hits = [f for f in frags if f.name == target]
            if not hits:
                raise CaseError(f"{case.id}: target '{target}' no existe en {side}/")
            if len(hits) > 1:
                raise CaseError(f"{case.id}: target '{target}' ambiguo en {side}/")
            f = hits[0]
            _check_secrets(case, f.text, f"{side}/{target}")
            texts[side].append(_squash(f.text))
            vuln = side == "vulnerable"
            records.append(
                ControlledRecord(
                    id=f"controlled::{case.id}::{side}::{target}",
                    text=f.text,
                    language=f.language,
                    fragment_kind=f.fragment_kind,
                    config_type=f.config_type or "",
                    framework=f.framework or "",
                    is_vulnerable=int(vuln),
                    cwe=case.cwe if vuln else "",
                    owasp2025=";".join(case.owasp2025) if vuln else "",
                    api2023=";".join(case.api2023) if vuln else "",
                    source="controlled",
                    source_project="jlscan-controlled",
                    source_url=f"data/controlled/{f.file}",
                    source_version=source_version,
                    file_path=f.file,
                    start_line=f.start_line,
                    end_line=f.end_line,
                    label_origin="controlled_manual",
                    case_id=case.id,
                    pair_role=side,
                    reviewed=case.reviewed,
                    label_note=case.justification,
                )
            )
    if set(texts["vulnerable"]) & set(texts["secure"]):
        raise CaseError(f"{case.id}: un fragmento vulnerable es idéntico a uno seguro")
    return records


def _squash(text: str) -> str:
    return re.sub(r"\s+", "", text)


def iter_case_dirs(root: Path) -> list[Path]:
    """Directorios de caso (los que contienen ``case.yaml``), ordenados."""
    return sorted(p.parent for p in root.glob("*/*/case.yaml"))


def load_all(root: Path, source_version: str = "") -> tuple[list[Case], list[ControlledRecord]]:
    """Carga y valida todos los casos bajo ``root``; falla con el primer caso inválido."""
    cases: list[Case] = []
    records: list[ControlledRecord] = []
    for d in iter_case_dirs(root):
        case = load_case(d)
        cases.append(case)
        records.extend(controlled_records(case, source_version))
    ids = [c.id for c in cases]
    if len(ids) != len(set(ids)):
        raise CaseError("ids de caso duplicados")
    return cases, records
