"""Detección de lenguaje, tipo de configuración y framework a partir de ruta y contenido."""

from __future__ import annotations

import re
from pathlib import Path, PurePath

CODE_EXTENSIONS: dict[str, str] = {
    ".py": "python",
    ".java": "java",
    ".ts": "typescript",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
}

_COMPOSE_RE = re.compile(r"^(docker-)?compose(\..+)?\.ya?ml$", re.IGNORECASE)
_APPCFG_RE = re.compile(r"^application(-[\w.-]+)?\.(ya?ml|properties)$", re.IGNORECASE)
_FRAMEWORK_MARKERS: dict[str, list[tuple[str, str]]] = {
    "typescript": [("@nestjs/", "nestjs"), ("express", "express"), ("fastify", "fastify")],
    "javascript": [("@nestjs/", "nestjs"), ("express", "express"), ("fastify", "fastify")],
    "java": [
        ("org.springframework", "spring"),
        ("javax.servlet", "servlet"),
        ("jakarta.servlet", "servlet"),
    ],
    "python": [("fastapi", "fastapi"), ("flask", "flask"), ("django", "django")],
}


def language_for_path(path: str | PurePath) -> str | None:
    """Lenguaje de código según la extensión, o ``None`` si no es código soportado."""
    return CODE_EXTENSIONS.get(PurePath(path).suffix.lower())


def config_type_for_path(path: str | PurePath, content: str | None = None) -> str | None:
    """Tipo de configuración soportado, o ``None``.

    Tipos: ``spring_yaml``, ``spring_properties``, ``dockerfile``, ``docker_compose``,
    ``openapi``, ``package_json``, ``pom_xml``, ``gradle``, ``requirements``, ``pyproject``.
    OpenAPI/Swagger se reconoce por contenido (``openapi:``/``swagger:`` en el documento).
    """
    p = PurePath(path)
    name = p.name
    low = name.lower()
    if low == "dockerfile" or low.startswith("dockerfile.") or low.endswith(".dockerfile"):
        return "dockerfile"
    if _COMPOSE_RE.match(name):
        return "docker_compose"
    if _APPCFG_RE.match(name):
        return "spring_properties" if low.endswith(".properties") else "spring_yaml"
    if low == "package.json":
        return "package_json"
    if low == "pom.xml":
        return "pom_xml"
    if low in {"build.gradle", "build.gradle.kts"}:
        return "gradle"
    if low == "requirements.txt":
        return "requirements"
    if low == "pyproject.toml":
        return "pyproject"
    if low.endswith((".yaml", ".yml", ".json")) and content is not None:
        head = content[:4000]
        if re.search(r'(^|\n|\s)"?(openapi|swagger)"?\s*:', head):
            return "openapi"
    return None


def detect_framework(language: str, source: str) -> str | None:
    """Framework principal inferido de imports (metadato; no asigna categorías OWASP)."""
    for marker, framework in _FRAMEWORK_MARKERS.get(language, []):
        if marker in source:
            return framework
    return None


def read_text(path: Path) -> str:
    """Lee un archivo como texto tolerando codificaciones raras."""
    return path.read_text(encoding="utf-8", errors="replace")
