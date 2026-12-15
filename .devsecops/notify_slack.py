#!/usr/bin/env python3
"""Notifica a Slack (Incoming Webhook) el resultado del control de seguridad de un Pull Request.

Diseño (sección 4.5 del enunciado, adaptada de Telegram a Slack):
  * Credenciales (equivalentes a TELEGRAM_BOT_TOKEN y TELEGRAM_CHAT_ID del enunciado), como GitHub Secrets:
      SLACK_BOT_TOKEN   token del bot (xoxb-...), permiso mínimo chat:write
      SLACK_CHANNEL_ID  identificador del canal (C...)
    Alternativa sin bot: SLACK_WEBHOOK_URL (Incoming Webhook). Si hay token y canal se usa la API del bot.
    Nunca se imprimen ni se guardan.
  * Solo HTTPS: https://slack.com/api/chat.postMessage o https://hooks.slack.com/services/...
  * El contenido se arma a partir de devsecops-resultado.json: sin fragmentos de código fuente.
    Ese JSON puede venir de un PR no confiable, así que cada campo se sanea (control, longitud,
    caracteres especiales de mrkdwn) y los datos de contexto del PR (repositorio, PR, ramas,
    autor, commit, enlace) tienen prioridad cuando llegan por variables NOTIFY_* de confianza.
  * Un fallo de red o de Slack se registra y termina con código 0: el bloqueo del merge lo decide
    el control de seguridad, nunca esta notificación (escenario E12).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

TIMEOUT_S = 10
MAX_FINDINGS_SHOWN = 8
CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def clean(value: object, limit: int = 160) -> str:
    """Texto seguro para mrkdwn de Slack: sin control, sin menciones/enlaces inyectados, acotado."""
    text = CONTROL.sub("", str(value if value is not None else "—"))
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = text.replace("`", "'").replace("*", "").replace("_", " ").replace("~", "-")
    return text[: limit - 1] + "…" if len(text) > limit else text


def valid_webhook(url: str) -> bool:
    parsed = urlparse(url)
    return parsed.scheme == "https" and parsed.hostname == "hooks.slack.com" and parsed.path.startswith("/services/")


def build_payload(result: dict, ctx: dict) -> dict:
    status = result.get("resultado", "ERROR")
    findings = result.get("hallazgos_bloqueantes", []) or []
    error = status == "ERROR"
    header = "⚠️ ALERTA DE SEGURIDAD: ANÁLISIS FALLIDO, MERGE BLOQUEADO" if error else "🚨 ALERTA DE SEGURIDAD: MERGE BLOQUEADO"
    state = "Integración rechazada (bloqueo preventivo: el modelo no pudo completar el análisis)" if error else "Integración rechazada"

    services = ", ".join(clean(s, 60) for s in result.get("microservicios_afectados", [])) or "—"
    integration = f"{clean(ctx['source'], 60)} → {clean(ctx['target'], 60)}"
    fields = [
        ("Repositorio", clean(ctx["repo"], 80)),
        ("Desarrollador", clean(ctx["actor"], 60)),
        ("Pull Request", f"#{clean(ctx['pr'], 10)}"),
        ("Commit", clean(ctx["sha"], 12)),
        ("Integración", integration),
        ("Microservicios", services),
    ]
    blocks: list[dict] = [
        {"type": "header", "text": {"type": "plain_text", "text": header[:150], "emoji": True}},
        {"type": "section", "fields": [{"type": "mrkdwn", "text": f"*{k}:*\n{v}"} for k, v in fields]},
    ]
    if error:
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": f"*Motivo:* {clean(result.get('error'), 300)}"}})
    else:
        lines = []
        for i, f in enumerate(findings[:MAX_FINDINGS_SHOWN], 1):
            cats = ", ".join(clean(c, 20) for c in f.get("owasp_top10_2025", []) + f.get("owasp_api_2023", [])) or "sin categoría"
            lines.append(
                f"*{i}.* {clean(f.get('severidad'), 10)} · {cats} · `{clean(f.get('archivo'), 80)}:{clean(f.get('linea'), 6)}` "
                f"(confianza {clean(f.get('confianza'), 5)})"
            )
        if len(findings) > MAX_FINDINGS_SHOWN:
            lines.append(f"… y {len(findings) - MAX_FINDINGS_SHOWN} más (ver reporte)")
        sev = ", ".join(f"{clean(k, 10)}: {clean(v, 4)}" for k, v in (result.get("por_severidad") or {}).items()) or "—"
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": "*Resultados del análisis*\n" + "\n".join(lines)}})
        blocks.append({"type": "section", "text": {"type": "mrkdwn",
                       "text": f"*Total de vulnerabilidades detectadas:* {len(findings)}\n*Severidad:* {sev}"}})
    blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": f"*Estado:* 🔒 {state}"}})
    if ctx["run_url"].startswith("https://github.com/"):
        blocks.append({"type": "actions", "elements": [{
            "type": "button", "text": {"type": "plain_text", "text": "Consultar reporte en GitHub Actions"},
            "url": ctx["run_url"]}]})
    return {"text": f"{header} · {ctx['repo']} PR #{ctx['pr']}", "blocks": blocks}


def context(result: dict) -> dict:
    env = os.environ.get
    return {
        "repo": env("NOTIFY_REPO") or result.get("repositorio", "—"),
        "actor": env("NOTIFY_ACTOR") or result.get("desarrollador", "—"),
        "pr": env("NOTIFY_PR") or result.get("pull_request", "—"),
        "sha": env("NOTIFY_SHA") or result.get("commit", "—"),
        "source": env("NOTIFY_SOURCE") or result.get("rama_origen", "—"),
        "target": env("NOTIFY_TARGET") or result.get("rama_destino", "—"),
        "run_url": env("NOTIFY_RUN_URL") or result.get("enlace_ejecucion", ""),
    }


def valid_bot(token: str, channel: str) -> bool:
    return token.startswith("xoxb-") and re.fullmatch(r"[CG][A-Z0-9]{8,}", channel) is not None


def send_bot(payload: dict, token: str, channel: str) -> None:
    req = urllib.request.Request(
        "https://slack.com/api/chat.postMessage",
        data=json.dumps({**payload, "channel": channel}).encode("utf-8"),
        headers={"Content-Type": "application/json; charset=utf-8", "Authorization": f"Bearer {token}"},
        method="POST")
    with urllib.request.urlopen(req, timeout=TIMEOUT_S) as resp:  # noqa: S310 - URL fija https
        data = json.loads(resp.read().decode("utf-8", "replace"))
    if not data.get("ok"):
        raise RuntimeError(f"Slack respondió error: {clean(data.get('error'), 40)}")


def send(payload: dict, webhook: str) -> None:
    req = urllib.request.Request(
        webhook, data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=TIMEOUT_S) as resp:  # noqa: S310 - URL validada (https + hooks.slack.com)
        body = resp.read().decode("utf-8", "replace").strip()
        if resp.status != 200 or body != "ok":
            raise RuntimeError(f"Slack respondió {resp.status}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--result", required=True, help="ruta de devsecops-resultado.json")
    ap.add_argument("--dry-run", action="store_true", help="imprime el mensaje sin enviarlo")
    args = ap.parse_args(argv)

    try:
        result = json.loads(Path(args.result).read_text(encoding="utf-8"))
        if not isinstance(result, dict):
            raise ValueError("el resultado no es un objeto JSON")
        payload = build_payload(result, context(result))
    except Exception as exc:  # noqa: BLE001
        print(f"::warning title=Slack::no se pudo preparar la notificación ({type(exc).__name__})")
        return 0
    if args.dry_run:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    token = os.environ.get("SLACK_BOT_TOKEN", "")
    channel = os.environ.get("SLACK_CHANNEL_ID", "")
    webhook = os.environ.get("SLACK_WEBHOOK_URL", "")
    if token or channel:
        if not valid_bot(token, channel):
            print("::warning title=Slack::SLACK_BOT_TOKEN (xoxb-...) o SLACK_CHANNEL_ID (C...) ausente o inválido; no se envía.")
            return 0
        sender = lambda: send_bot(payload, token, channel)  # noqa: E731
    elif webhook:
        if not valid_webhook(webhook):
            print("::warning title=Slack::SLACK_WEBHOOK_URL no es una URL HTTPS de hooks.slack.com; no se envía.")
            return 0
        sender = lambda: send(payload, webhook)  # noqa: E731
    else:
        print("::warning title=Slack::no hay credenciales (SLACK_BOT_TOKEN y SLACK_CHANNEL_ID); no se envía la notificación.")
        return 0
    try:
        sender()
        print("Notificación enviada a Slack.")
    except (urllib.error.URLError, OSError, RuntimeError, ValueError) as exc:
        # Sin detalle de la excepción: podría incluir credenciales.
        print(f"::warning title=Slack::falló el envío de la notificación ({type(exc).__name__}). "
              "El bloqueo del merge no se ve afectado.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
