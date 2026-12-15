"""Recolección de archivos a analizar, con exclusiones y registro de los omitidos (RF06).

Recorre el proyecto podando directorios de dependencias/compilados y devuelve, además de los
archivos aceptados, cada archivo omitido con su motivo (binario, demasiado grande, test excluido,
lenguaje no soportado). No fragmenta ni predice: eso lo hace ``scanner.py``.
"""

from __future__ import annotations

import os
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from jlscan.parsing.languages import config_type_for_path, language_for_path

# Directorios que nunca se analizan (dependencias, compilados, IDE, datos estáticos).
EXCLUDED_DIRS = frozenset(
    {
        ".git", ".idea", ".vscode", ".gradle", ".mvn", "node_modules", "vendor", "venv", ".venv",
        "__pycache__", ".mypy_cache", ".pytest_cache", ".tox", "build", "dist", "target", ".next",
        "migrations", "certs", "public",
    }
)  # fmt: skip
# Directorios de pruebas: se excluyen salvo ``include_tests``.
TEST_DIRS = frozenset({"test", "tests", "__tests__"})
MAX_FILE_BYTES = 1_000_000

REASON_TEST = "código de test (excluido)"
REASON_BIG = "demasiado grande"
REASON_BINARY = "binario"
REASON_UNSUPPORTED = "lenguaje/tipo no soportado"
_STRUCTURED_SUFFIXES = {".yaml", ".yml", ".json"}


@dataclass(frozen=True)
class SkippedFile:
    """Archivo no analizado y motivo."""

    path: str  # relativa a la raíz, separador ``/``
    reason: str


@dataclass
class Collection:
    """Resultado de recorrer el proyecto."""

    root: Path
    files: list[Path] = field(default_factory=list)
    skipped: list[SkippedFile] = field(default_factory=list)
    excluded_dirs: list[str] = field(default_factory=list)

    def skipped_by_reason(self) -> dict[str, int]:
        """Conteo de archivos omitidos por motivo."""
        return dict(Counter(s.reason for s in self.skipped))


def is_test_file(name: str) -> bool:
    """``True`` si el nombre sigue una convención de archivo de pruebas."""
    low = name.lower()
    return (
        low.startswith("test_")
        or low.endswith(("_test.py", ".test.ts", ".test.js", ".spec.ts", ".spec.js", "test.java"))
        or low in {"tests.py", "conftest.py"}
    )


def _is_binary(path: Path) -> bool:
    """Heurística clásica: un byte NUL en el primer bloque."""
    try:
        with path.open("rb") as handle:
            return b"\x00" in handle.read(2048)
    except OSError:
        return True


def _is_candidate(path: Path) -> bool:
    return bool(
        language_for_path(path)
        or config_type_for_path(path)
        or path.suffix.lower() in _STRUCTURED_SUFFIXES
    )


def collect(root: Path, include_tests: bool = False) -> Collection:
    """Recorre ``root`` y separa archivos aceptados de omitidos (orden estable)."""
    root = root.resolve()
    result = Collection(root=root)
    pruned = EXCLUDED_DIRS if include_tests else EXCLUDED_DIRS | TEST_DIRS
    for current, dirs, names in os.walk(root):
        base = Path(current)
        keep = sorted(d for d in dirs if d not in pruned)
        result.excluded_dirs.extend(
            (base / d).relative_to(root).as_posix() for d in sorted(dirs) if d in pruned
        )
        dirs[:] = keep
        for name in sorted(names):
            path = base / name
            rel = path.relative_to(root).as_posix()
            if path.is_symlink() or not path.is_file():
                continue
            if not _is_candidate(path):
                result.skipped.append(SkippedFile(rel, REASON_UNSUPPORTED))
            elif not include_tests and is_test_file(name):
                result.skipped.append(SkippedFile(rel, REASON_TEST))
            elif path.stat().st_size > MAX_FILE_BYTES:
                result.skipped.append(SkippedFile(rel, REASON_BIG))
            elif _is_binary(path):
                result.skipped.append(SkippedFile(rel, REASON_BINARY))
            else:
                result.files.append(path)
    result.files.sort(key=lambda p: p.relative_to(root).as_posix())
    return result


def collect_files(root: Path, include_tests: bool = False) -> list[Path]:
    """Solo los archivos aceptados (atajo de :func:`collect`)."""
    return collect(root, include_tests).files
