"""Normalización y tokenización de código (fase Modify).

Se aplica igual en entrenamiento y en escaneo (vive dentro del ``Pipeline`` serializado).
Pasos: quitar comentarios → abstraer literales → separar identificadores → minúsculas.

Decisiones de diseño:

* Los literales de cadena se abstraen a ``str`` y los números a ``num``, pero un literal
  **corto y con forma de palabra** (``"MD5"``, ``"SHA-256"``, ``"*"``, ``"AES/ECB/..."``) deja
  además tokens ``lit_<palabra>``: en el dataset hay pares vulnerable/seguro que difieren solo
  en un literal (D-12) y abstraerlos del todo los volvería indistinguibles.
* Los identificadores se conservan completos (``executequery``) y además se separan por
  camelCase/snake_case (``execute``, ``query``) para que TF-IDF generalice entre APIs.
* Los operadores que importan para la inyección (concatenación, interpolación) se emiten como
  tokens ``op_*``.
"""

from __future__ import annotations

import re

import pandas as pd

from jlscan.dataset.build import strip_comments

__all__ = [
    "CODE_COLUMNS",
    "clean_code",
    "normalize_label_list",
    "normalize_metadata",
    "tokenize_code",
    "tokens_to_text",
]

CODE_COLUMNS = ("text", "language", "fragment_kind", "config_type", "framework")

_STRING = re.compile(
    r"(?P<prefix>(?<![A-Za-z0-9_])[fFrRbBuU]{0,2})(?P<q>\"\"\"|'''|\"|'|`)(?P<body>(?:\\.|(?!(?P=q)).)*?)(?P=q)",
    re.S,
)
_NUMBER = re.compile(r"\b0[xX][0-9a-fA-F]+\b|\b\d+(?:\.\d+)?\b")
_TOKEN = re.compile(
    r"@?[A-Za-z_$][A-Za-z0-9_$]*"  # identificadores y anotaciones
    r"|\$\{|\{\{"  # interpolación
    r"|==|!=|=>|->|\+|%|\*"
)
_CAMEL = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+")
_LITERAL_WORD = re.compile(r"[A-Za-z0-9_\-*/.:]{1,40}")
_LIT_PART = re.compile(r"[A-Za-z0-9]+|\*")
_PLACEHOLDER = re.compile(r"%s|%d|\{\}|\{[a-zA-Z_]\w*\}|\$\{[^}]*\}")

_OPERATORS = {
    "+": "op_plus",
    "%": "op_percent",
    "*": "op_star",
    "==": "op_eq",
    "!=": "op_neq",
    "=>": "op_arrow",
    "->": "op_arrow",
    "${": "op_interp",
    "{{": "op_interp",
}


def _abstract_string(match: re.Match[str]) -> str:
    """Sustituye un literal por ``STR`` + palabras del literal si es corto; marca f-strings."""
    prefix = match.group("prefix").lower()
    body = match.group("body")
    parts = ["STR"]
    if "f" in prefix or _PLACEHOLDER.search(body):
        parts.append("INTERP")
    if len(body) <= 40 and _LITERAL_WORD.fullmatch(body):
        parts.extend(f"LIT_{'STAR' if p == '*' else p.upper()}" for p in _LIT_PART.findall(body))
    return " " + " ".join(parts) + " "


def clean_code(text: str, language: str) -> str:
    """Quita comentarios y abstrae literales (cadenas → ``STR …``, números → ``NUM``)."""
    text = strip_comments(text if isinstance(text, str) else "", language)
    text = _STRING.sub(_abstract_string, text)
    return _NUMBER.sub(" NUM ", text)


def _split_identifier(word: str) -> list[str]:
    """``executeQuery`` → ``['execute', 'query']``; ``max_retry_2`` → ``['max', 'retry', '2']``."""
    parts: list[str] = []
    for chunk in re.split(r"[_$]+", word):
        parts.extend(m.lower() for m in _CAMEL.findall(chunk))
    return parts


def tokenize_code(text: str, language: str = "text") -> list[str]:
    """Convierte un fragmento en una lista de tokens normalizados (minúsculas).

    >>> tokenize_code('stmt.executeQuery("SELECT * FROM t WHERE id=" + id)', "java")[:4]
    ['stmt', 'executequery', 'execute', 'query']
    """
    tokens: list[str] = []
    for raw in _TOKEN.findall(clean_code(text, language)):
        if raw in _OPERATORS:
            tokens.append(_OPERATORS[raw])
            continue
        if raw in {"STR", "NUM", "INTERP"} or raw.startswith("LIT_"):
            tokens.append(raw.lower())
            continue
        annotation = raw.startswith("@")
        word = raw.lstrip("@")
        if not word:
            continue
        full = word.lower().replace("$", "")
        tokens.append(f"at_{full}" if annotation else full)
        parts = _split_identifier(word)
        if len(parts) > 1:
            tokens.extend(parts)
    return tokens


def tokens_to_text(text: str, language: str = "text") -> str:
    """Tokens unidos por espacios: entrada lista para ``TfidfVectorizer`` (``split()``)."""
    return " ".join(tokenize_code(text, language))


def normalize_label_list(value: object) -> list[str]:
    """Normaliza una celda de etiquetas (``'A05:2025;A04:2025'``, vacío/NaN) a lista ordenada.

    Quita espacios, descarta vacíos y duplicados, y unifica mayúsculas (``cwe-89`` → ``CWE-89``).
    """
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return []
    items = (v.strip().upper() for v in str(value).replace(",", ";").split(";"))
    return sorted({v for v in items if v and v != "NAN"})


def normalize_metadata(df: pd.DataFrame) -> pd.DataFrame:
    """Devuelve las columnas de entrada del modelo con metadatos categóricos sin nulos.

    Nulos de ``config_type``/``framework``/``fragment_kind`` → ``"none"``; el resto en minúsculas.
    ``text`` nulo → cadena vacía. No modifica el DataFrame original.
    """
    out = df.reindex(columns=list(CODE_COLUMNS)).copy()
    out["text"] = out["text"].fillna("").astype(str)
    for col in CODE_COLUMNS[1:]:
        out[col] = out[col].fillna("none").astype(str).str.strip().str.lower().replace("", "none")
    return out
