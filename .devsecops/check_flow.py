#!/usr/bin/env python3
"""Validación del flujo de ramas e integridad del pipeline de un Pull Request.

  flow       -> la combinación origen/destino debe ser feature/* -> dev, dev -> test o test -> main,
                y el PR debe provenir de este mismo repositorio (procedencia; sin forks).
  integrity  -> los archivos protegidos (workflows, política, modelo) solo pueden ser modificados por
                los mantenedores listados en la política de la RAMA DESTINO (no la del PR).

Código de salida: 0 permitido, 1 bloqueado, 2 uso o política ilegible (también bloquea).
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import sys
from pathlib import Path


def flow_allowed(source: str, target: str, policy: dict) -> bool:
    return any(
        target == rule["target"] and fnmatch.fnmatchcase(source, rule["source"])
        for rule in policy.get("allowed_flows", [])
    )


def flow_errors(source: str, target: str, head_repo: str, base_repo: str, policy: dict) -> list[str]:
    errors = []
    if not source or not target:
        errors.append("no se pudo determinar la rama de origen o destino")
    elif not flow_allowed(source, target, policy):
        errors.append(
            f"integración no permitida: {source} -> {target}. "
            "Solo se permite feature/* -> dev, dev -> test y test -> main."
        )
    if head_repo and base_repo and head_repo != base_repo:
        errors.append(f"procedencia no confiable: el PR viene de un fork ({head_repo})")
    return errors


def integrity_errors(changed: list[str], actor: str, policy: dict) -> list[str]:
    protected = tuple(policy.get("protected_paths", []))
    touched = [f for f in changed if f.startswith(protected)]
    if touched and actor not in policy.get("pipeline_maintainers", []):
        return [f"{actor or 'usuario desconocido'} no está autorizado a modificar archivos del pipeline: "
                + ", ".join(touched[:10])]
    return []


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("flow")
    f.add_argument("--policy", required=True)
    f.add_argument("--source", required=True)
    f.add_argument("--target", required=True)
    f.add_argument("--head-repo", default="")
    f.add_argument("--base-repo", default="")
    i = sub.add_parser("integrity")
    i.add_argument("--policy", required=True)
    i.add_argument("--actor", required=True)
    i.add_argument("--changed-files", required=True, help="archivo con un path por línea")
    args = ap.parse_args(argv)
    try:
        policy = json.loads(Path(args.policy).read_text(encoding="utf-8"))
        if args.cmd == "flow":
            errors = flow_errors(args.source, args.target, args.head_repo, args.base_repo, policy)
        else:
            changed = [l.strip() for l in Path(args.changed_files).read_text(encoding="utf-8").splitlines() if l.strip()]
            errors = integrity_errors(changed, args.actor, policy)
    except (OSError, json.JSONDecodeError, KeyError) as exc:
        print(f"::error title=Política::no se pudo evaluar ({type(exc).__name__}): bloqueo preventivo")
        return 2
    for e in errors:
        print(f"::error title=Flujo de ramas::{e}" if args.cmd == "flow" else f"::error title=Integridad del pipeline::{e}")
    if not errors:
        print("OK: " + ("flujo de ramas permitido" if args.cmd == "flow" else "sin modificaciones no autorizadas del pipeline"))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
