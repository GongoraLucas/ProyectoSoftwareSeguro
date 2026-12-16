#!/usr/bin/env python3
"""Control de seguridad del pipeline DevSecOps: ejecuta JLScan sobre los cambios de un Pull Request.

Flujo (Figura 5 del enunciado):
  1. Identifica los archivos y líneas modificados con ``git diff`` (rama base ... head).
  2. Ejecuta el modelo de minería de datos (CLI ``jlscan scan``) y lee su reporte JSON.
  3. Se queda con los hallazgos que tocan las líneas modificadas (``--scope diff``) o con todos
     (``--scope full``, control final de ``main``) y aplica la política de ``policy.json``.
  4. Escribe ``devsecops-resultado.json`` (evidencia + insumo de la notificación) y ``resumen.md``.

Códigos de salida (Tabla 1): 0 = sin hallazgos bloqueantes, 1 = hallazgos bloqueantes,
2 = el modelo no pudo completar el análisis (se bloquea preventivamente: falla cerrada).

Solo usa la biblioteca estándar. No incluye fragmentos de código en el resultado.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

EXIT_OK, EXIT_VULNS, EXIT_ERROR = 0, 1, 2
SEVERITY_ORDER = {"BAJA": 0, "MEDIA": 1, "ALTA": 2, "CRITICA": 3}
HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


class AnalysisError(Exception):
    """El análisis no pudo completarse (se traduce en el código de salida 2)."""


# --------------------------------------------------------------------------- git / diff
def run_git(args: list[str], cwd: Path) -> str:
    proc = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise AnalysisError(f"git {' '.join(args)} falló: {proc.stderr.strip()[:300]}")
    return proc.stdout


def parse_added_lines(diff_text: str) -> dict[str, list[tuple[int, int]]]:
    """Convierte ``git diff --unified=0`` en {archivo: [(inicio, fin), ...]} de líneas añadidas/modificadas."""
    changes: dict[str, list[tuple[int, int]]] = {}
    current: str | None = None
    for line in diff_text.splitlines():
        if line.startswith("+++ "):
            target = line[4:].strip()
            current = None if target == "/dev/null" else target.removeprefix("b/")
            if current is not None:
                changes.setdefault(current, [])
        elif line.startswith("@@") and current is not None:
            m = HUNK_RE.match(line)
            if not m:
                continue
            start = int(m.group(1))
            count = int(m.group(2)) if m.group(2) is not None else 1
            if count > 0:
                changes[current].append((start, start + count - 1))
    return changes


def changed_lines(repo: Path, base: str, head: str) -> dict[str, list[tuple[int, int]]]:
    # Tres puntos: cambios del PR respecto al ancestro común (lo que GitHub muestra en el PR).
    out = run_git(["diff", "--unified=0", "--no-color", "--no-ext-diff", f"{base}...{head}"], repo)
    return parse_added_lines(out)


# --------------------------------------------------------------------------- política
def load_policy(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise AnalysisError(f"no se pudo leer la política {path}: {exc}") from exc


def is_excluded(file: str, policy: dict) -> bool:
    for pattern in policy.get("scan", {}).get("exclude_paths", []):
        if file == pattern or (pattern.endswith("/") and file.startswith(pattern)):
            return True
        if fnmatch.fnmatch(file, pattern):
            return True
    return False


def service_for(file: str, policy: dict) -> str:
    for prefix, name in policy.get("services", {}).items():
        if file.startswith(prefix):
            return name
    return "(raíz)"


def repo_path(finding: dict) -> str:
    """Ruta del hallazgo relativa a la raíz del repositorio.

    JLScan entrega ``file`` relativo al microservicio y ``path`` relativo a la raíz; la política
    (``exclude_paths``, ``services``) y el ``git diff`` usan rutas desde la raíz.
    """
    return str(finding.get("path") or finding.get("file", ""))


def overlaps(finding: dict, ranges: list[tuple[int, int]]) -> bool:
    start = int(finding.get("line") or 0)
    end = int(finding.get("end_line") or start)
    return any(start <= r_end and end >= r_start for r_start, r_end in ranges)


def is_blocking(finding: dict, rules: dict) -> bool:
    severity = SEVERITY_ORDER.get(str(finding.get("severity")), -1)
    if severity < SEVERITY_ORDER.get(rules.get("min_severity", "ALTA"), 2):
        return False
    if float(finding.get("confidence") or 0.0) < float(rules.get("min_confidence", 0.8)):
        return False
    if finding.get("status") in set(rules.get("exclude_status", [])):
        return False
    if rules.get("require_risky_signal", True):
        risky = set(rules.get("risky_signals", []))
        observed = {s.get("name") for s in (finding.get("evidence") or {}).get("signals", [])}
        if not observed & risky:
            return False
    return True


def evaluate(report: dict, policy: dict, scope: str, changes: dict[str, list[tuple[int, int]]]):
    """Devuelve (hallazgos en alcance, hallazgos bloqueantes)."""
    in_scope, blocking = [], []
    rules = policy.get("blocking", {})
    for finding in report.get("findings", []):
        file = repo_path(finding)
        if is_excluded(file, policy):
            continue
        if scope == "diff" and not (file in changes and overlaps(finding, changes[file])):
            continue
        in_scope.append(finding)
        if is_blocking(finding, rules):
            blocking.append(finding)
    return in_scope, blocking


def affected_services(files: list[str], policy: dict) -> list[str]:
    return sorted({service_for(f, policy) for f in files})


def slim(finding: dict, policy: dict) -> dict:
    """Campos mínimos del enunciado (4.3, req. 7); sin fragmentos de código."""
    file = repo_path(finding)
    return {
        "id": finding.get("id"),
        "fingerprint": finding.get("fingerprint"),
        "microservicio": service_for(file, policy),
        "archivo": file,
        "linea": finding.get("line"),
        "linea_fin": finding.get("end_line"),
        "owasp_top10_2025": finding.get("owasp2025", []),
        "owasp_api_2023": finding.get("api2023", []),
        "severidad": finding.get("severity"),
        "descripcion": finding.get("description"),
        "confianza": finding.get("confidence"),
        "recomendacion": finding.get("recommendation"),
        "estado": finding.get("status"),
    }


# --------------------------------------------------------------------------- ejecución del modelo
def run_model(repo: Path, out_dir: Path, policy: dict, timeout: int) -> dict:
    command = os.environ.get("JLSCAN_BIN") or shutil.which("jlscan")
    if not command:
        raise AnalysisError("no se encontró el ejecutable 'jlscan' (¿se instaló tools/jlscan?)")
    standards = policy.get("scan", {}).get("standards", "owasp2025,api2023")
    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = [command, "scan", str(repo), "--standards", standards, "--format", "json,html",
           "--output", str(out_dir), "--quiet"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise AnalysisError(f"no se pudo ejecutar el modelo: {type(exc).__name__}") from exc
    if proc.returncode != 0:
        tail = (proc.stderr or proc.stdout).strip().splitlines()[-3:]
        raise AnalysisError(f"el modelo terminó con código {proc.returncode}: {' | '.join(tail)[:300]}")
    report_path = out_dir / "analisis.json"
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise AnalysisError(f"reporte del modelo ausente o ilegible: {report_path}") from exc
    if not isinstance(report.get("findings"), list):
        raise AnalysisError("el reporte del modelo no contiene la lista 'findings'")
    return report


# --------------------------------------------------------------------------- salida
def render_summary(result: dict) -> str:
    icon = {"APROBADO": "✅", "RECHAZADO": "🚫", "ERROR": "⚠️"}[result["resultado"]]
    lines = [
        f"## {icon} Control de seguridad (JLScan): {result['resultado']}",
        "",
        f"- **Commit:** `{result['commit_corto']}`  |  **Integración:** `{result['rama_origen']}` → `{result['rama_destino']}`",
        f"- **Alcance:** {result['alcance']}  |  **Microservicios afectados:** {', '.join(result['microservicios_afectados']) or '—'}",
        f"- **Hallazgos en alcance:** {result['totales']['en_alcance']}  |  **Bloqueantes:** {result['totales']['bloqueantes']}",
    ]
    if result.get("error"):
        lines += ["", f"**Error del análisis:** {result['error']}", "", "El merge se bloquea preventivamente (código de salida 2)."]
    if result["hallazgos_bloqueantes"]:
        lines += ["", "| Microservicio | Archivo:línea | Categoría | Severidad | Confianza |", "|---|---|---|---|---|"]
        for f in result["hallazgos_bloqueantes"]:
            cats = ", ".join(f["owasp_top10_2025"] + f["owasp_api_2023"]) or "—"
            lines.append(f"| {f['microservicio']} | `{f['archivo']}:{f['linea']}` | {cats} | {f['severidad']} | {f['confianza']} |")
    lines += ["", "_Los hallazgos son potenciales (modelo de minería de datos): requieren verificación humana._"]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", default=".", help="raíz del repositorio")
    ap.add_argument("--base", help="rama/SHA base del PR (p. ej. origin/dev)")
    ap.add_argument("--head", default="HEAD", help="SHA/rama con los cambios")
    ap.add_argument("--scope", choices=("diff", "full"), default="diff")
    ap.add_argument("--policy", default=None, help="ruta de policy.json (por defecto .devsecops/policy.json)")
    ap.add_argument("--output", default="reportes", help="directorio de reportes")
    ap.add_argument("--source", default=os.environ.get("GITHUB_HEAD_REF", ""))
    ap.add_argument("--target", default=os.environ.get("GITHUB_BASE_REF", ""))
    ap.add_argument("--pr", default=os.environ.get("PR_NUMBER", ""))
    ap.add_argument("--timeout", type=int, default=900)
    args = ap.parse_args(argv)

    repo = Path(args.repo).resolve()
    out_dir = Path(args.output).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    result: dict = {
        "repositorio": os.environ.get("GITHUB_REPOSITORY", repo.name),
        "desarrollador": os.environ.get("GITHUB_ACTOR", ""),
        "commit": "", "commit_corto": "",
        "pull_request": args.pr, "rama_origen": args.source, "rama_destino": args.target,
        "alcance": args.scope, "generado": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "enlace_ejecucion": "", "resultado": "ERROR", "codigo_salida": EXIT_ERROR,
        "microservicios_afectados": [], "archivos_modificados": [],
        "totales": {"en_alcance": 0, "bloqueantes": 0}, "por_severidad": {}, "por_categoria": {},
        "hallazgos_bloqueantes": [], "modelo": None, "error": None,
    }
    server, run_id = os.environ.get("GITHUB_SERVER_URL"), os.environ.get("GITHUB_RUN_ID")
    if server and run_id and os.environ.get("GITHUB_REPOSITORY"):
        result["enlace_ejecucion"] = f"{server}/{os.environ['GITHUB_REPOSITORY']}/actions/runs/{run_id}"

    code = EXIT_ERROR
    try:
        policy = load_policy(Path(args.policy) if args.policy else repo / ".devsecops" / "policy.json")
        # En CI se analiza el commit de merge del PR, pero se reporta el commit que subió el desarrollador.
        result["commit"] = os.environ.get("PR_HEAD_SHA") or run_git(["rev-parse", args.head], repo).strip()
        result["commit_corto"] = result["commit"][:7]
        changes: dict[str, list[tuple[int, int]]] = {}
        if args.scope == "diff":
            if not args.base:
                raise AnalysisError("--base es obligatorio con --scope diff")
            changes = changed_lines(repo, args.base, args.head)
            result["archivos_modificados"] = sorted(changes)
            result["microservicios_afectados"] = affected_services(sorted(changes), policy)
        report = run_model(repo, out_dir, policy, args.timeout)
        meta = report.get("metadata", {})
        result["modelo"] = {"version": meta.get("model_version"), "herramienta": meta.get("tool_version")}
        in_scope, blocking = evaluate(report, policy, args.scope, changes)
        if args.scope == "full":
            result["microservicios_afectados"] = affected_services(sorted({f["file"] for f in in_scope}), policy)
        result["totales"] = {"en_alcance": len(in_scope), "bloqueantes": len(blocking)}
        for key, bucket in (("severity", "por_severidad"),):
            for f in blocking:
                result[bucket][f[key]] = result[bucket].get(f[key], 0) + 1
        for f in blocking:
            for cat in f.get("owasp2025", []) + f.get("api2023", []):
                result["por_categoria"][cat] = result["por_categoria"].get(cat, 0) + 1
        result["hallazgos_bloqueantes"] = [slim(f, policy) for f in blocking]
        code = EXIT_VULNS if blocking else EXIT_OK
        result["resultado"] = "RECHAZADO" if blocking else "APROBADO"
    except AnalysisError as exc:
        result["error"] = str(exc)
        code = EXIT_ERROR
    except Exception as exc:  # noqa: BLE001 - falla cerrada: cualquier imprevisto bloquea
        result["error"] = f"error inesperado: {type(exc).__name__}: {exc}"
        code = EXIT_ERROR

    result["codigo_salida"] = code
    (out_dir / "devsecops-resultado.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    summary = render_summary(result)
    (out_dir / "resumen.md").write_text(summary, encoding="utf-8")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(summary)
    print(summary)
    if result["error"]:
        print(f"::error title=Análisis de seguridad::{result['error']}")
    elif code == EXIT_VULNS:
        print(f"::error title=Vulnerabilidades bloqueantes::{len(result['hallazgos_bloqueantes'])} hallazgo(s) bloqueante(s)")
    return code


if __name__ == "__main__":
    sys.exit(main())
