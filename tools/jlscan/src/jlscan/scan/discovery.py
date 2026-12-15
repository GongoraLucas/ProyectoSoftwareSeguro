"""Descubrimiento de microservicios, lenguajes y tecnologías (RF06).

Un microservicio es un directorio con manifiesto (``package.json``, ``pom.xml``, ``build.gradle``,
``requirements.txt``, ``pyproject.toml``, ``Pipfile``) o ``Dockerfile``, o un directorio referido
por ``build.context`` de un ``docker-compose.yml``.
Un candidato solo es servicio si contiene código fuente soportado (un ``Dockerfile`` o
un ``requirements.txt`` en ``docs/`` o ``scripts/`` no lo convierte en microservicio). Si hay
servicios anidados gana el más externo, salvo que sea un agregador sin código propio (``pom.xml``
padre, ``package.json`` de workspaces): entonces mandan sus hijos. Una carpeta llamada
``service`` sin manifiesto nunca es un servicio.
Los archivos fuera de todo servicio pertenecen al pseudo-servicio ``(raíz)``.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

import yaml

from jlscan.parsing.languages import config_type_for_path, language_for_path, read_text
from jlscan.scan.collector import EXCLUDED_DIRS, TEST_DIRS, Collection, collect

ROOT_SERVICE = "(raíz)"
MANIFESTS = frozenset(
    {
        "package.json", "pom.xml", "build.gradle", "build.gradle.kts", "requirements.txt",
        "pyproject.toml", "Pipfile",
    }
)  # fmt: skip

# (patrón en minúsculas dentro del manifiesto, etiqueta de tecnología)
_TECH_MARKERS: tuple[tuple[str, str], ...] = (
    ("@nestjs/core", "NestJS"), ("\"express\"", "Express"), ("\"fastify\"", "Fastify"),
    ("\"react\"", "React"), ("\"next\"", "Next.js"), ("\"typeorm\"", "TypeORM"),
    ("\"mongoose\"", "Mongoose"), ("\"sequelize\"", "Sequelize"), ("\"prisma\"", "Prisma"),
    ("spring-boot-starter-web", "Spring Web"), ("spring-boot-starter-security", "Spring Security"),
    ("spring-boot-starter-data-jpa", "Spring Data JPA"), ("spring-boot", "Spring Boot"),
    ("fastapi", "FastAPI"), ("flask", "Flask"), ("django", "Django"),
    ("sqlalchemy", "SQLAlchemy"), ("pymongo", "PyMongo"), ("pydantic", "Pydantic"),
)  # fmt: skip
# Directorios auxiliares: un manifiesto aquí no define un microservicio (salvo compose).
_AUXILIARY_DIRS = frozenset(
    {"docs", "doc", "scripts", "script", "tools", "tooling", "examples", "example",
     "e2e", "benchmarks", "migrations", "docker", ".github", ".devcontainer"}
)  # fmt: skip
_COMPOSE_NAMES = re.compile(r"^(docker-)?compose(\..+)?\.ya?ml$", re.IGNORECASE)


@dataclass
class Service:
    """Microservicio descubierto."""

    name: str
    path: str  # relativa a la raíz (``.`` para el pseudo-servicio raíz)
    languages: list[str] = field(default_factory=list)
    technologies: list[str] = field(default_factory=list)
    manifests: list[str] = field(default_factory=list)
    has_dockerfile: bool = False
    compose_service: str | None = None
    published_ports: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)  # relativas a la raíz, analizadas

    @property
    def is_root(self) -> bool:
        return self.name == ROOT_SERVICE


@dataclass
class Discovery:
    """Resultado del descubrimiento sobre un proyecto."""

    root: Path
    services: list[Service]
    collection: Collection
    compose_files: list[str] = field(default_factory=list)

    @property
    def microservices(self) -> list[Service]:
        """Servicios reales (sin el pseudo-servicio raíz)."""
        return [s for s in self.services if not s.is_root]

    def service_for(self, rel_path: str) -> Service:
        """Servicio dueño de ``rel_path`` (el de ruta más larga que la contiene)."""
        best: Service | None = None
        for service in self.microservices:
            if _is_within(rel_path, service.path) and (
                best is None or len(service.path) > len(best.path)
            ):
                best = service
        if best:
            return best
        root_service = next((s for s in self.services if s.is_root), None)
        return root_service or Service(name=ROOT_SERVICE, path=".")


def _is_within(rel_path: str, service_path: str) -> bool:
    return (
        service_path == "." or rel_path == service_path or rel_path.startswith(service_path + "/")
    )


def _walk_dirs(root: Path, include_tests: bool) -> list[Path]:
    """Directorios del proyecto sin los excluidos (con ``root`` incluido)."""
    pruned = EXCLUDED_DIRS if include_tests else EXCLUDED_DIRS | TEST_DIRS
    found = [root]
    stack = [root]
    while stack:
        for child in sorted(stack.pop().iterdir()):
            if child.is_dir() and not child.is_symlink() and child.name not in pruned:
                found.append(child)
                stack.append(child)
    return found


def _compose_services(root: Path, compose: Path) -> dict[str, tuple[str | None, list[str]]]:
    """``{nombre: (directorio de build relativo a root o None, puertos publicados)}``."""
    try:
        doc = yaml.safe_load(read_text(compose)) or {}
    except yaml.YAMLError:
        return {}
    services = doc.get("services") if isinstance(doc, dict) else None
    out: dict[str, tuple[str | None, list[str]]] = {}
    for name, spec in (services or {}).items():
        if not isinstance(spec, dict):
            continue
        build = spec.get("build")
        context = build.get("context", ".") if isinstance(build, dict) else build
        target: str | None = None
        if isinstance(context, str):
            resolved = (compose.parent / context).resolve()
            try:
                target = resolved.relative_to(root).as_posix()
            except ValueError:
                target = None
        ports = [str(p) for p in (spec.get("ports") or []) if isinstance(p, (str, int, dict))]
        out[str(name)] = (target, ports)
    return out


def _technologies(manifest_texts: list[str]) -> list[str]:
    blob = "\n".join(manifest_texts).lower()
    return [label for marker, label in _TECH_MARKERS if marker in blob]


def _outermost(paths: set[str]) -> list[str]:
    """Quita rutas anidadas dentro de otra ya presente."""
    chosen: list[str] = []
    for path in sorted(paths, key=lambda p: (len(PurePosixPath(p).parts), p)):
        if not any(_is_within(path, parent) for parent in chosen):
            chosen.append(path)
    return sorted(chosen)


def _has_code(rel: str, code_files: list[str]) -> bool:
    return any(_is_within(f, rel) for f in code_files)


def _select_services(
    candidates: set[str], code_files: list[str], compose_targets: set[str]
) -> list[str]:
    """Filtra candidatos sin código o auxiliares y resuelve el anidamiento."""
    valid = {
        c
        for c in candidates
        if _has_code(c, code_files)
        and (c in compose_targets or not set(PurePosixPath(c).parts) & _AUXILIARY_DIRS)
    }
    chosen: list[str] = []
    for path in sorted(valid, key=lambda p: (len(PurePosixPath(p).parts), p)):
        if any(_is_within(path, parent) for parent in chosen):
            continue
        children = [c for c in valid if c != path and _is_within(c, path)]
        own_code = [
            f for f in code_files
            if _is_within(f, path) and not any(_is_within(f, c) for c in children)
        ]  # fmt: skip
        if len(children) >= 2 and not own_code and path not in compose_targets:
            continue  # agregador: sus hijos se evalúan por separado
        chosen.append(path)
    return sorted(chosen)


def discover(root: Path, include_tests: bool = False) -> Discovery:
    """Descubre microservicios, lenguajes y tecnologías bajo ``root``."""
    root = root.resolve()
    collection = collect(root, include_tests)
    candidates: set[str] = set()
    compose_files: list[Path] = []
    for directory in _walk_dirs(root, include_tests):
        rel = directory.relative_to(root).as_posix()
        names = {p.name for p in directory.iterdir() if p.is_file()}
        if any(_COMPOSE_NAMES.match(n) for n in names):
            compose_files.extend(directory / n for n in sorted(names) if _COMPOSE_NAMES.match(n))
        if rel != "." and (names & MANIFESTS or any(n.lower() == "dockerfile" for n in names)):
            candidates.add(rel)

    compose_info: dict[str, tuple[str, list[str]]] = {}  # directorio -> (nombre, puertos)
    for compose in compose_files:
        for name, (target, ports) in _compose_services(root, compose).items():
            if target and target != ".":
                candidates.add(target)
                compose_info.setdefault(target, (name, ports))

    code_files = [
        rel
        for p in collection.files
        if language_for_path(rel := p.relative_to(root).as_posix())
    ]
    selected = _select_services(candidates, code_files, set(compose_info))
    services = [_build_service(root, rel, collection, compose_info) for rel in selected]
    root_files = [
        p.relative_to(root).as_posix()
        for p in collection.files
        if not any(_is_within(p.relative_to(root).as_posix(), s.path) for s in services)
    ]
    root_has_code = any(language_for_path(f) for f in root_files)
    if (not services and root_files) or root_has_code:
        root_service = Service(name=ROOT_SERVICE, path=".", files=root_files)
        _fill_languages(root_service)
        root_service.manifests = [f for f in root_files if "/" not in f and f in MANIFESTS]
        root_service.technologies = _technologies(
            [read_text(root / f) for f in root_service.manifests]
        )
        root_service.has_dockerfile = any(f.lower().startswith("dockerfile") for f in root_files)
        services.append(root_service)
    return Discovery(
        root=root,
        services=services,
        collection=collection,
        compose_files=[c.relative_to(root).as_posix() for c in compose_files],
    )


def _fill_languages(service: Service) -> None:
    counts = Counter(lang for f in service.files if (lang := language_for_path(f)))
    service.languages = [lang for lang, _ in counts.most_common()]


def _build_service(
    root: Path, rel: str, collection: Collection, compose_info: dict[str, tuple[str, list[str]]]
) -> Service:
    directory = root / rel
    files = [
        p.relative_to(root).as_posix()
        for p in collection.files
        if _is_within(p.relative_to(root).as_posix(), rel)
    ]
    manifests = [f for f in files if PurePosixPath(f).name in MANIFESTS]
    service = Service(name=PurePosixPath(rel).name, path=rel, files=files, manifests=manifests)
    _fill_languages(service)
    service.technologies = _technologies([read_text(root / m) for m in manifests])
    service.has_dockerfile = any(
        config_type_for_path(f) == "dockerfile" and PurePosixPath(f).parent.as_posix() == rel
        for f in files
    ) or any(n.name.lower() == "dockerfile" for n in directory.iterdir() if n.is_file())
    if rel in compose_info:
        service.compose_service, service.published_ports = compose_info[rel]
    return service
