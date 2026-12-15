"""Modelo de datos del fragmento (unidad de análisis de JLScan) y división en ventanas."""

from __future__ import annotations

from dataclasses import dataclass, replace

MAX_LINES = 200
OVERLAP = 20


@dataclass(frozen=True)
class Fragment:
    """Fragmento de código o configuración con su procedencia (líneas 1-indexadas, inclusivas)."""

    file: str
    start_line: int
    end_line: int
    language: str
    fragment_kind: str  # "code" | "config"
    text: str
    name: str = ""
    unit: str = ""  # function | module_level | class_members | block ...
    config_type: str | None = None
    framework: str | None = None
    context: str = ""  # decoradores/anotaciones de las clases contenedoras
    service: str | None = None


def split_windows(
    fragment: Fragment, max_lines: int = MAX_LINES, overlap: int = OVERLAP
) -> list[Fragment]:
    """Divide un fragmento de más de ``max_lines`` líneas en ventanas solapadas."""
    lines = fragment.text.splitlines()
    if len(lines) <= max_lines:
        return [fragment]
    step = max_lines - overlap
    out: list[Fragment] = []
    for i, begin in enumerate(range(0, len(lines), step)):
        chunk = lines[begin : begin + max_lines]
        out.append(
            replace(
                fragment,
                text="\n".join(chunk),
                start_line=fragment.start_line + begin,
                end_line=fragment.start_line + begin + len(chunk) - 1,
                name=f"{fragment.name}#{i + 1}" if fragment.name else f"#{i + 1}",
            )
        )
        if begin + max_lines >= len(lines):
            break
    return out
