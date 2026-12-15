"""Tablas de correspondencia CWE ↔ OWASP (T1.6).

Las filas oficiales se **extraen de las páginas de owasp.org** (sección «List of Mapped CWEs»
del Top 10:2025 y referencias CWE de cada riesgo de API Security 2023); nada se escribe de memoria.
Los CWE del dataset sin entrada oficial se marcan ``sin_mapeo`` (categoría vacía).
"""

from __future__ import annotations

import re
from pathlib import Path

TOP10_BASE = "https://owasp.org/Top10/2025/"
API_BASE = "https://owasp.org/API-Security/editions/2023/en/"

TOP10_PAGES = {
    "A01:2025": "A01_2025-Broken_Access_Control",
    "A02:2025": "A02_2025-Security_Misconfiguration",
    "A03:2025": "A03_2025-Software_Supply_Chain_Failures",
    "A04:2025": "A04_2025-Cryptographic_Failures",
    "A05:2025": "A05_2025-Injection",
    "A06:2025": "A06_2025-Insecure_Design",
    "A07:2025": "A07_2025-Authentication_Failures",
    "A08:2025": "A08_2025-Software_or_Data_Integrity_Failures",
    "A09:2025": "A09_2025-Security_Logging_and_Alerting_Failures",
    "A10:2025": "A10_2025-Mishandling_of_Exceptional_Conditions",
}
API_PAGES = {
    "API1:2023": "0xa1-broken-object-level-authorization",
    "API2:2023": "0xa2-broken-authentication",
    "API3:2023": "0xa3-broken-object-property-level-authorization",
    "API4:2023": "0xa4-unrestricted-resource-consumption",
    "API5:2023": "0xa5-broken-function-level-authorization",
    "API6:2023": "0xa6-unrestricted-access-to-sensitive-business-flows",
    "API7:2023": "0xa7-server-side-request-forgery",
    "API8:2023": "0xa8-security-misconfiguration",
    "API9:2023": "0xa9-improper-inventory-management",
    "API10:2023": "0xaa-unsafe-consumption-of-apis",
}

_TAG = re.compile(r"<[^>]+>")
_CWE = re.compile(r"CWE-(\d+)")


def top10_cwes(html: str) -> list[str]:
    """CWE de la sección «List of Mapped CWEs» (la última ocurrencia del ancla)."""
    i = html.rfind('id="list-of-mapped-cwes"')
    if i < 0:
        return []
    body = html[i:].split("</article>")[0]
    return sorted({f"CWE-{n}" for n in _CWE.findall(_TAG.sub(" ", body))}, key=_cwe_num)


def api_cwes(html: str) -> list[str]:
    """CWE referenciados en la página de un riesgo de API Security 2023."""
    return sorted({f"CWE-{n}" for n in _CWE.findall(html)}, key=_cwe_num)


def _cwe_num(cwe: str) -> int:
    return int(cwe.split("-")[1])


def dataset_cwes(interim_dir: Path) -> set[str]:
    """CWE presentes en los CSV intermedios (``data/interim/*.csv``)."""
    import csv

    found: set[str] = set()
    for path in sorted(interim_dir.glob("*_sample.csv")):
        with path.open(encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                if row.get("cwe"):
                    found.add(row["cwe"])
    return found


def build_rows(
    pages: dict[str, str], base: str, extractor, dataset: set[str], standard: str, tipo: str
) -> list[dict[str, str]]:
    """Filas oficiales + ``sin_mapeo`` para CWE del dataset ausentes del estándar."""
    rows: list[dict[str, str]] = []
    mapped: set[str] = set()
    for code, html in pages.items():
        slug = TOP10_PAGES.get(code) or API_PAGES[code]
        for cwe in extractor(html):
            rows.append({"cwe": cwe, standard: code, "tipo": tipo, "source_url": f"{base}{slug}/"})
            mapped.add(cwe)
    for cwe in sorted(dataset - mapped, key=_cwe_num):
        rows.append({"cwe": cwe, standard: "", "tipo": "sin_mapeo", "source_url": ""})
    return sorted(rows, key=lambda r: (_cwe_num(r["cwe"]), r[standard]))


def relation_rows(top10: list[dict[str, str]], api: list[dict[str, str]]) -> list[dict[str, str]]:
    """Relaciones Top 10 ↔ API: CWE compartidos (evidencia) + relaciones del equipo (D-10)."""
    by_t: dict[str, set[str]] = {}
    by_a: dict[str, set[str]] = {}
    for r in top10:
        if r["owasp2025"]:
            by_t.setdefault(r["owasp2025"], set()).add(r["cwe"])
    for r in api:
        if r["api2023"]:
            by_a.setdefault(r["api2023"], set()).add(r["cwe"])
    rows: dict[tuple[str, str], dict[str, str]] = {}
    for t, tc in by_t.items():
        for a, ac in by_a.items():
            shared = sorted(tc & ac, key=_cwe_num)
            if shared:
                rows[(t, a)] = {
                    "owasp2025": t,
                    "api2023": a,
                    "relacion": "cwe_compartido",
                    "justificacion": "Comparten " + ", ".join(shared) + " en las fuentes oficiales",
                }
    for (t, a), why in TEAM_RELATIONS.items():
        if (t, a) not in rows:
            rows[(t, a)] = {
                "owasp2025": t,
                "api2023": a,
                "relacion": "derivado_equipo",
                "justificacion": why,
            }
    return [rows[k] for k in sorted(rows, key=lambda k: (_code_num(k[0]), _code_num(k[1])))]


def _code_num(code: str) -> int:
    return int(re.search(r"\d+", code).group())


# Relaciones temáticas usadas por la doble etiqueta de casos controlados (PROGRESS D-10).
TEAM_RELATIONS: dict[tuple[str, str], str] = {
    (
        "A01:2025",
        "API1:2023",
    ): "Autorización a nivel de objeto es un caso de control de acceso roto",
    (
        "A01:2025",
        "API5:2023",
    ): "Autorización a nivel de función es un caso de control de acceso roto",
    ("A01:2025", "API7:2023"): "SSRF quedó integrado en Broken Access Control en el Top 10:2025",
    ("A07:2025", "API2:2023"): "Autenticación rota de API ≈ fallos de autenticación",
    ("A02:2025", "API8:2023"): "Ambas son configuración de seguridad incorrecta",
}
