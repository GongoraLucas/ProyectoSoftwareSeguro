"""Escáner: descubre servicios, fragmenta, calcula características y predice con el bundle.

Flujo de ``scan_project`` (T6.2): descubrimiento (``discovery.py``) → fragmentación por archivo →
pipeline de características + modelo (el bundle se carga **una sola vez**) → tabla de predicciones.
Solo carga el bundle: nunca reentrena (regla 3) y no asigna categorías con reglas (regla 2).
``scan_directory`` se conserva como atajo plano para el hold-out (T5.4).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path

import pandas as pd

from jlscan.model.bundle import Bundle, load_bundle
from jlscan.model.predict import predict
from jlscan.parsing.config_parser import parse_config
from jlscan.parsing.fragment import Fragment
from jlscan.parsing.languages import config_type_for_path, language_for_path, read_text
from jlscan.parsing.segmenter import segment_source
from jlscan.scan.collector import collect_files
from jlscan.scan.discovery import Discovery, discover


def fragments_of(path: Path, root: Path) -> list[Fragment]:
    """Fragmentos de un archivo (ruta relativa a ``root``, separador ``/``)."""
    rel = path.relative_to(root).as_posix()
    text = read_text(path)
    language = language_for_path(path)
    if language:
        return segment_source(text, language, rel)
    config_type = config_type_for_path(path, text)
    return parse_config(text, config_type, rel) if config_type else []


def fragments_frame(root: Path) -> pd.DataFrame:
    """DataFrame de fragmentos con las columnas de entrada del pipeline y su procedencia."""
    rows = [asdict(f) for p in collect_files(root) for f in fragments_of(p, root)]
    return pd.DataFrame(rows)


def scan_directory(root: Path, bundle: Bundle | None = None) -> pd.DataFrame:
    """Fragmenta ``root`` y añade ``p_vuln``, ``status`` y ``labels`` (lista de categorías)."""
    frame = fragments_frame(root)
    if frame.empty:
        return frame
    preds = predict(frame, bundle or load_bundle())
    frame["p_vuln"] = [p.p_vuln for p in preds]
    frame["status"] = [p.status for p in preds]
    frame["labels"] = [p.labels for p in preds]
    frame["p_cats"] = [p.p_cats for p in preds]
    return frame


@dataclass
class ScanResult:
    """Resultado del escaneo de un proyecto (insumo de T6.3 hallazgos y T6.4 reportes)."""

    discovery: Discovery
    bundle: Bundle
    fragments: pd.DataFrame  # fragmentos + service, p_vuln, status, labels, p_cats
    errors: list[str] = field(default_factory=list)  # archivos que no pudieron fragmentarse

    @property
    def files_analyzed(self) -> int:
        return len(self.discovery.collection.files) - len(self.errors)

    @property
    def flagged(self) -> pd.DataFrame:
        """Fragmentos con ``p_vuln ≥ τ1`` (``REQUIERE_VERIFICACION`` o ``PENDIENTE_REVISION``)."""
        if self.fragments.empty:
            return self.fragments
        return self.fragments[self.fragments["status"] != "SIN_HALLAZGO"]


def scan_project(
    root: Path, bundle: Bundle | None = None, include_tests: bool = False
) -> ScanResult:
    """Escanea ``root`` completo. Un archivo ilegible o con error de parseo se registra en
    ``errors`` y no interrumpe el escaneo."""
    found = discover(root, include_tests)
    loaded = bundle or load_bundle()
    rows: list[dict] = []
    errors: list[str] = []
    for path in found.collection.files:
        rel = path.relative_to(found.root).as_posix()
        try:
            fragments = fragments_of(path, found.root)
        except (OSError, ValueError, SyntaxError, UnicodeError) as exc:
            errors.append(f"{rel}: {type(exc).__name__}")
            continue
        service = found.service_for(rel).name
        rows.extend({**asdict(f), "service": service} for f in fragments)
    frame = pd.DataFrame(rows)
    if not frame.empty:
        preds = predict(frame, loaded)
        frame["p_vuln"] = [p.p_vuln for p in preds]
        frame["status"] = [p.status for p in preds]
        frame["labels"] = [p.labels for p in preds]
        frame["p_cats"] = [p.p_cats for p in preds]
    return ScanResult(discovery=found, bundle=loaded, fragments=frame, errors=errors)
