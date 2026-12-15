"""Parsers de archivos de configuración: dividen cada tipo en bloques lógicos con sus líneas.

Trabajan por líneas (no cargan el documento) para conservar la numeración exacta:
YAML (clave de primer nivel; ``services``/``paths`` por hijo), ``.properties`` (por prefijo),
Dockerfile (por etapa ``FROM``), JSON (clave de primer nivel; ``paths`` por ruta), ``pom.xml``
(hijos de ``<project>``), Gradle (bloques de primer nivel), ``requirements.txt`` (un bloque) y
``pyproject.toml`` (por sección). JSON minificado en una línea se devuelve como un solo bloque.
"""

from __future__ import annotations

import re
from pathlib import Path

from jlscan.parsing.fragment import Fragment, split_windows
from jlscan.parsing.languages import config_type_for_path, read_text

_YAML_KEY = re.compile(r"^(\s*)(?:\"([^\"]+)\"|'([^']+)'|([^\s#:\-][^:#]*?))\s*:(?:\s|$)")
_DESCEND_YAML = {"docker_compose": {"services"}, "openapi": {"paths"}}
_LANG = {
    "spring_yaml": "yaml",
    "docker_compose": "yaml",
    "openapi": "yaml",
    "spring_properties": "properties",
    "dockerfile": "dockerfile",
    "package_json": "json",
    "pom_xml": "xml",
    "gradle": "gradle",
    "requirements": "text",
    "pyproject": "toml",
}

Block = tuple[str, int, int]  # (nombre, línea_inicio 0-idx, línea_fin 0-idx inclusiva)


def _trim(lines: list[str], start: int, end: int) -> tuple[int, int]:
    while end > start and not lines[end].strip():
        end -= 1
    return start, end


def _blocks_from_starts(lines: list[str], starts: list[tuple[str, int]], limit: int) -> list[Block]:
    out: list[Block] = []
    for k, (name, begin) in enumerate(starts):
        end = (starts[k + 1][1] if k + 1 < len(starts) else limit) - 1
        b, e = _trim(lines, begin, end)
        out.append((name, b, e))
    return out


def _yaml_key(line: str) -> tuple[int, str] | None:
    if not line.strip() or line.lstrip().startswith(("#", "-")):
        return None
    m = _YAML_KEY.match(line)
    if not m:
        return None
    return len(m.group(1)), (m.group(2) or m.group(3) or m.group(4)).strip()


def _yaml_blocks(lines: list[str], config_type: str) -> list[Block]:
    top = [(k[1], i) for i, ln in enumerate(lines) if (k := _yaml_key(ln)) and k[0] == 0]
    blocks = _blocks_from_starts(lines, top, len(lines))
    descend = _DESCEND_YAML.get(config_type, set())
    out: list[Block] = []
    for name, b, e in blocks:
        if name not in descend:
            out.append((name, b, e))
            continue
        child_indent = next((k[0] for ln in lines[b + 1 : e + 1] if (k := _yaml_key(ln))), None)
        kids = [
            (f"{name}.{k[1]}", i)
            for i in range(b + 1, e + 1)
            if (k := _yaml_key(lines[i])) and k[0] == child_indent
        ]
        if not kids:
            out.append((name, b, e))
            continue
        if kids[0][1] - 1 > b:
            out.append((name, b, kids[0][1] - 1))
        out.extend(_blocks_from_starts(lines, kids, e + 1))
    return out


def _properties_blocks(lines: list[str]) -> list[Block]:
    groups: dict[str, list[int]] = {}
    for i, ln in enumerate(lines):
        s = ln.strip()
        if not s or s.startswith(("#", "!")) or "=" not in s and ":" not in s:
            continue
        key = re.split(r"[=:]", s, maxsplit=1)[0].strip()
        parts = key.split(".")
        groups.setdefault(".".join(parts[: min(2, len(parts) - 1)]) or parts[0], []).append(i)
    return [(g, idx[0], idx[-1]) for g, idx in groups.items()]


def _dockerfile_blocks(lines: list[str]) -> list[Block]:
    starts = [
        (f"stage:{ln.split()[1] if len(ln.split()) > 1 else 'unknown'}", i)
        for i, ln in enumerate(lines)
        if re.match(r"\s*FROM\s", ln, re.IGNORECASE)
    ]
    if not starts:
        return [("dockerfile", *_trim(lines, 0, len(lines) - 1))] if lines else []
    blocks = _blocks_from_starts(lines, starts, len(lines))
    if starts[0][1] > 0 and any(ln.strip() for ln in lines[: starts[0][1]]):
        blocks.insert(0, ("preamble", 0, starts[0][1] - 1))  # ARG previo al primer FROM
    return blocks


def _json_blocks(lines: list[str], descend: set[str]) -> list[Block]:
    """Bloques por clave de nivel 1 (y nivel 2 para claves en ``descend``) en JSON indentado."""
    key_re = re.compile(r'^\s*"((?:[^"\\]|\\.)*)"\s*:')
    depth = 0
    in_str = False
    before: list[int] = []
    after: list[int] = []
    for ln in lines:
        before.append(depth)
        esc = False
        for ch in ln:
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
            elif ch == '"':
                in_str = True
            elif ch in "{[":
                depth += 1
            elif ch in "}]":
                depth -= 1
        in_str = False
        after.append(depth)

    def value_end(i: int) -> int:
        j = i
        while j < len(lines) - 1 and after[j] > before[i]:
            j += 1
        return j

    out: list[Block] = []
    for i, ln in enumerate(lines):
        m = key_re.match(ln)
        if not m or before[i] != 1:
            continue
        name, end = m.group(1), value_end(i)
        kids = [
            (f"{name}.{k.group(1)}", j)
            for j in range(i + 1, end + 1)
            if before[j] == 2 and (k := key_re.match(lines[j]))
        ]
        if name in descend and kids:
            out.extend((n, j, value_end(j)) for n, j in kids)
        else:
            out.append((name, i, end))
    if not out and lines:
        return [("document", *_trim(lines, 0, len(lines) - 1))]
    return out


_XML_TAG = re.compile(r"<(/?)([A-Za-z_][\w.:-]*)([^<>]*?)(/?)>")


def _xml_blocks(lines: list[str]) -> list[Block]:
    """Hijos directos del elemento raíz (``<dependencies>``, ``<build>``, ``<parent>``...)."""
    depth = 0
    in_comment = False
    out: list[Block] = []
    cur: tuple[str, int] | None = None
    for i, ln in enumerate(lines):
        text = ln
        if in_comment:
            if "-->" not in text:
                continue
            in_comment, text = False, text.split("-->", 1)[1]
        text = re.sub(r"<!--.*?-->", "", text)
        if "<!--" in text:
            in_comment, text = True, text.split("<!--", 1)[0]
        for m in _XML_TAG.finditer(text):
            closing, tag, _, selfclose = m.groups()
            if closing:
                depth -= 1
                if depth == 1 and cur:
                    out.append((cur[0], cur[1], i))
                    cur = None
            else:
                depth += 1
                if depth == 2 and cur is None:
                    cur = (tag, i)
                if selfclose:
                    depth -= 1
                    if depth == 1 and cur:
                        out.append((cur[0], cur[1], i))
                        cur = None
    return out or ([("document", *_trim(lines, 0, len(lines) - 1))] if lines else [])


def _gradle_blocks(lines: list[str]) -> list[Block]:
    out: list[Block] = []
    depth, start, name = 0, None, ""
    for i, ln in enumerate(lines):
        if depth == 0 and ln.strip() and not ln.lstrip().startswith(("//", "/*", "*")):
            start, name = i, ln.split("{")[0].strip().split()[0] if ln.split() else "misc"
        depth += ln.count("{") - ln.count("}")
        if depth <= 0 and start is not None:
            out.append((name, start, i))
            start, depth = None, 0
    return out


def _toml_blocks(lines: list[str]) -> list[Block]:
    starts = [
        (m.group(1), i) for i, ln in enumerate(lines) if (m := re.match(r"^\s*\[+([^\]]+)\]+", ln))
    ]
    if not starts:
        return [("document", *_trim(lines, 0, len(lines) - 1))] if lines else []
    blocks = _blocks_from_starts(lines, starts, len(lines))
    if starts[0][1] > 0 and any(ln.strip() for ln in lines[: starts[0][1]]):
        blocks.insert(0, ("root", 0, starts[0][1] - 1))
    return blocks


def parse_config(text: str, config_type: str, file: str = "") -> list[Fragment]:
    """Divide ``text`` (de tipo ``config_type``) en fragmentos de configuración."""
    lines = text.splitlines()
    if not lines:
        return []
    if config_type in {"spring_yaml", "docker_compose", "openapi"} and file.lower().endswith(
        ".json"
    ):
        blocks = _json_blocks(lines, {"paths"} if config_type == "openapi" else set())
    elif config_type in {"spring_yaml", "docker_compose", "openapi"}:
        blocks = _yaml_blocks(lines, config_type)
    elif config_type == "spring_properties":
        blocks = _properties_blocks(lines)
    elif config_type == "dockerfile":
        blocks = _dockerfile_blocks(lines)
    elif config_type == "package_json":
        blocks = _json_blocks(lines, set())
    elif config_type == "pom_xml":
        blocks = _xml_blocks(lines)
    elif config_type == "gradle":
        blocks = _gradle_blocks(lines)
    elif config_type == "requirements":
        blocks = [("dependencies", *_trim(lines, 0, len(lines) - 1))]
    elif config_type == "pyproject":
        blocks = _toml_blocks(lines)
    else:
        raise ValueError(f"Tipo de configuración no soportado: {config_type}")
    framework = "spring" if config_type.startswith("spring_") else None
    out: list[Fragment] = []
    for name, b, e in blocks:
        chunk = "\n".join(lines[b : e + 1])
        if not chunk.strip():
            continue
        out.extend(
            split_windows(
                Fragment(
                    file=file,
                    start_line=b + 1,
                    end_line=e + 1,
                    language=_LANG[config_type],
                    fragment_kind="config",
                    text=chunk,
                    name=name,
                    unit="block",
                    config_type=config_type,
                    framework=framework,
                )
            )
        )
    return out


def parse_config_file(path: Path, display_path: str | None = None) -> list[Fragment]:
    """Detecta el tipo de configuración de ``path`` y lo fragmenta (``[]`` si no es soportado)."""
    text = read_text(path)
    config_type = config_type_for_path(path, text)
    if config_type is None:
        return []
    return parse_config(text, config_type, display_path or str(path))
