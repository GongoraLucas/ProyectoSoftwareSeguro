"""Segmentador de código: divide un archivo fuente en fragmentos (función/método/bloque).

Usa tree-sitter (``tree-sitter-language-pack``). Si el parser no está disponible, cae a ``ast``
(Python) o a un segmentador heurístico por llaves (Java/TS/JS). Los decoradores/anotaciones
del propio método van dentro del fragmento; los de las clases contenedoras van en ``context``.
El código "suelto" (constantes, ``app.use(cors())``, campos) se emite como ``module_level`` /
``class_members`` en tramos contiguos.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

from jlscan.parsing.fragment import Fragment, split_windows
from jlscan.parsing.languages import detect_framework, language_for_path, read_text

_FUNC_TYPES = {
    "python": {"function_definition"},
    "java": {"method_declaration", "constructor_declaration"},
    "typescript": {"function_declaration", "generator_function_declaration", "method_definition"},
    "javascript": {"function_declaration", "generator_function_declaration", "method_definition"},
}
_CLASS_TYPES = {
    "python": {"class_definition"},
    "java": {"class_declaration", "interface_declaration", "record_declaration"},
    "typescript": {"class_declaration", "abstract_class_declaration"},
    "javascript": {"class_declaration"},
}
_SKIP_TYPES = {
    "comment",
    "line_comment",
    "block_comment",
    "import_statement",
    "import_from_statement",
    "future_import_statement",
    "import_declaration",
    "package_declaration",
    "pass_statement",
    "type_alias_declaration",
    "empty_statement",
    "ERROR",
}
_FUNCISH = {"arrow_function", "function_expression", "function", "generator_function"}
_MAX_CTX = 300


def _has_funcish(node) -> bool:
    stack = [node]
    while stack:
        n = stack.pop()
        if n.type in _FUNCISH:
            return True
        stack.extend(n.children)
    return False


class _Collector:
    def __init__(self, src: bytes, language: str, file: str, framework: str | None) -> None:
        self.src, self.language, self.file, self.framework = src, language, file, framework
        self.out: list[Fragment] = []

    def _emit(self, first, last, name: str, unit: str, ctx: list[str]) -> None:
        text = self.src[first.start_byte : last.end_byte].decode("utf-8", errors="replace")
        self.out.append(
            Fragment(
                file=self.file,
                start_line=first.start_point[0] + 1,
                end_line=last.end_point[0] + 1,
                language=self.language,
                fragment_kind="code",
                text=text,
                name=name,
                unit=unit,
                framework=self.framework,
                context=" | ".join(ctx)[:_MAX_CTX],
            )
        )

    def _name(self, node) -> str:
        if node.type in {"lexical_declaration", "variable_declaration"}:
            decl = next((c for c in node.children if c.type == "variable_declarator"), None)
            if decl is not None:
                node = decl
        n = node.child_by_field_name("name")
        if n is not None:
            return n.text.decode("utf-8", errors="replace")
        first_line = node.text.decode("utf-8", errors="replace").splitlines()[0]
        return first_line.strip()[:60]

    def walk(self, children, ctx: list[str], scope: str) -> None:
        pending: list = []
        run: list[tuple] = []  # (first, last)

        def flush() -> None:
            if run:
                unit = "module_level" if scope == "module" else "class_members"
                self._emit(run[0][0], run[-1][1], scope, unit, ctx)
                run.clear()

        for ch in children:
            if not ch.is_named:
                continue
            t = ch.type
            if t == "decorator":
                pending.append(ch)
                continue
            if t in _SKIP_TYPES or (t == "interface_declaration" and self.language != "java"):
                continue
            first = pending[0] if pending else ch
            pending = []
            if self.language == "python" and t == "expression_statement":
                if ch.children and ch.children[0].type == "string":
                    continue  # docstring
            if t == "decorated_definition":
                inner = ch.child_by_field_name("definition")
                flush()
                if inner is not None and inner.type in _CLASS_TYPES["python"]:
                    self._class(ch, inner, ctx)
                else:
                    self._emit(
                        ch, ch, self._name(inner) if inner is not None else "", "function", ctx
                    )
            elif t in _FUNC_TYPES[self.language]:
                flush()
                self._emit(first, ch, self._name(ch), "function", ctx)
            elif t in _CLASS_TYPES[self.language]:
                flush()
                self._class(first, ch, ctx)
            elif t == "export_statement":
                flush()
                self.walk(ch.children, ctx, scope)
            elif (
                self.language in {"typescript", "javascript"}
                and t in {"lexical_declaration", "variable_declaration", "expression_statement"}
                and _has_funcish(ch)
            ):
                flush()
                self._emit(
                    first,
                    ch,
                    self._name(ch)
                    if t != "expression_statement"
                    else ch.text.decode("utf-8", errors="replace").splitlines()[0].strip()[:60],
                    "function",
                    ctx,
                )
            else:
                run.append((first, ch))
        flush()

    def _class(self, first, cls, ctx: list[str]) -> None:
        body = cls.child_by_field_name("body")
        if body is None:
            return
        header = self.src[first.start_byte : body.start_byte].decode("utf-8", errors="replace")
        header = re.sub(r"\s+", " ", header).strip()
        name_node = cls.child_by_field_name("name")
        name = name_node.text.decode("utf-8", errors="replace") if name_node else "class"
        self.walk(body.children, [*ctx, header], name)


def _parser(language: str):
    from tree_sitter_language_pack import get_parser

    return get_parser(language)  # type: ignore[arg-type]


def _segment_treesitter(source: str, language: str, file: str) -> list[Fragment]:
    src = source.encode("utf-8")
    tree = _parser(language).parse(src)
    col = _Collector(src, language, file, detect_framework(language, source))
    col.walk(tree.root_node.children, [], "module")
    return col.out


def _segment_python_ast(source: str, file: str) -> list[Fragment]:
    tree = ast.parse(source)
    lines = source.splitlines()
    fw = detect_framework("python", source)
    out: list[Fragment] = []

    def visit(body, ctx: str) -> None:
        for node in body:
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                start = min([node.lineno, *[d.lineno for d in node.decorator_list]])
                out.append(
                    Fragment(
                        file,
                        start,
                        node.end_lineno or start,
                        "python",
                        "code",
                        "\n".join(lines[start - 1 : node.end_lineno]),
                        node.name,
                        "function",
                        framework=fw,
                        context=ctx,
                    )
                )
            elif isinstance(node, ast.ClassDef):
                visit(node.body, f"class {node.name}")

    visit(tree.body, "")
    return out


_HEADER = re.compile(r"\)\s*(?:throws\s+[\w.,\s]+)?\s*(?::\s*[^={;]+)?\s*\{\s*$|=>\s*\{\s*$")
_NOT_FUNC = re.compile(
    r"^\s*(?:\}\s*)?(if|for|while|switch|catch|else|try|synchronized|do|class)\b"
)


def _segment_braces(source: str, language: str, file: str) -> list[Fragment]:
    """Fallback heurístico: cabecera que termina en ``{`` hasta el cierre balanceado."""
    lines = source.splitlines()
    fw = detect_framework(language, source)
    out: list[Fragment] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if _HEADER.search(line) and not _NOT_FUNC.match(line):
            start = i
            while start > 0 and lines[start - 1].lstrip().startswith("@"):
                start -= 1
            depth, j = 0, i
            while j < len(lines):
                depth += lines[j].count("{") - lines[j].count("}")
                if depth <= 0:
                    break
                j += 1
            end = min(j, len(lines) - 1)
            name = re.sub(r"\s+", " ", line).strip()[:60]
            out.append(
                Fragment(
                    file,
                    start + 1,
                    end + 1,
                    language,
                    "code",
                    "\n".join(lines[start : end + 1]),
                    name,
                    "function",
                    framework=fw,
                )
            )
            i = end + 1
        else:
            i += 1
    return out


def segment_source(source: str, language: str, file: str = "") -> list[Fragment]:
    """Segmenta ``source`` en fragmentos; los de más de 200 líneas se dividen en ventanas."""
    if language not in _FUNC_TYPES:
        raise ValueError(f"Lenguaje de código no soportado: {language}")
    try:
        fragments = _segment_treesitter(source, language, file)
    except Exception:  # parser no disponible: degradar sin romper el escaneo
        try:
            fragments = (
                _segment_python_ast(source, file)
                if language == "python"
                else _segment_braces(source, language, file)
            )
        except SyntaxError:
            fragments = []
    return [w for f in fragments for w in split_windows(f)]


def segment_file(path: Path, display_path: str | None = None) -> list[Fragment]:
    """Segmenta un archivo de código según su extensión (``[]`` si no está soportado)."""
    language = language_for_path(path)
    if language is None:
        return []
    return segment_source(read_text(path), language, display_path or str(path))
