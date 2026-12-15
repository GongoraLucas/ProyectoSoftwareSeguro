# SecureShop · Pipeline DevSecOps con minería de datos

Proyecto de microservicios (**Usuarios, Productos, Órdenes** + API Gateway nginx + PostgreSQL) con un pipeline **DevSecOps** en GitHub Actions que analiza cada Pull Request con el modelo de minería de datos **JLScan** (metodología SEMMA, OWASP Top 10:2025 y OWASP API Security Top 10:2023), bloquea el merge ante vulnerabilidades y avisa por **Slack**.

**Tecnologías:** NestJS 11 · TypeScript · PostgreSQL 16 · TypeORM · nginx · Docker Compose · Jest · GitHub Actions · Python 3.11 (JLScan) · Slack Bot API (`chat.postMessage`).

| Documento | Contenido |
| --- | --- |
| [`docs/DEVSECOPS.md`](docs/DEVSECOPS.md) | **Guía del pipeline**: arquitectura, política de bloqueo, configuración (Slack, ramas), escenarios E01–E12 con comandos, evidencias. |
| [`DESPLIEGUE.md`](DESPLIEGUE.md) | Instalación y ejecución de los microservicios (Docker Compose, seeds, pruebas). |
| [`docs/ARQUITECTURA.md`](docs/ARQUITECTURA.md) | **Diagrama de arquitectura** de la solución DevSecOps (componentes, flujo de ramas, pipeline y notificaciones). |
| [`docs/STRIDE.md`](docs/STRIDE.md) | Modelado de amenazas STRIDE (21 amenazas). |

## Arquitectura

```mermaid
flowchart LR
  Dev[Desarrollador] -- commit / push --> F[feature/*]
  F -- PR --> D[dev]
  D -- PR --> T[test]
  T -- PR --> M[main]
  F -. bloqueado .-> T
  F -. bloqueado .-> M
  D -. bloqueado .-> M
  PR[Pull Request] --> GA[GitHub Actions<br/>DevSecOps Pipeline]
  GA --> V{Validar ramas}
  V -- no --> B[Merge bloqueado]
  V -- si --> J[JLScan: git diff + modelo]
  J --> R[(Reporte JSON/HTML<br/>artefacto)]
  J -- hallazgos / error --> B
  J -- hallazgos / error --> W[workflow_run: Notificar a Slack]
  W -- HTTPS chat.postMessage --> S[Canal de Slack]
  J -- ok --> P[Compilar + pruebas unitarias / integración / API / auth]
  P -- ok --> OK[Merge habilitado]
  P -- falla --> B
```

Flujo obligatorio: `feature/* → dev → test → main`. Cualquier otra combinación se bloquea.

## Instalación y ejecución local

```bash
# Microservicios (ver DESPLIEGUE.md para el detalle)
cp .env.example .env
docker compose up -d --build --wait && ./scripts/seed.sh
docker compose --profile test run --rm tests          # pruebas e2e

# Pruebas unitarias y build
npm ci && npm run build && npm test

# Modelo de minería de datos (Python 3.11)
python3.11 -m venv .venv && source .venv/bin/activate
pip install ./tools/jlscan
jlscan scan . --standards owasp2025,api2023 --format json,html --output ./reportes

# Control diferencial tal como lo ejecuta el pipeline (cambios de la rama actual contra dev)
python3 .devsecops/scan_diff.py --scope diff --base origin/dev --head HEAD --output reportes
echo $?     # 0 = sin bloqueantes · 1 = vulnerabilidades · 2 = el modelo falló
```

## Configuración del pipeline (resumen)

1. Crear la app de Slack (scope `chat:write`) y guardar las credenciales como secretos: `gh secret set SLACK_BOT_TOKEN` y `gh secret set SLACK_CHANNEL_ID`.
2. Subir `main`, crear `dev` y `test` desde `main`.
3. Activar la protección de ramas: `./scripts/setup-branch-protection.sh`.

Los pasos detallados, la política de bloqueo y los escenarios de validación están en [`docs/DEVSECOPS.md`](docs/DEVSECOPS.md).

## Integrantes

| Integrante | Aportes |
| --- | --- |
| Lucas Góngora | Usuarios y Productos, esquemas y seeds, Docker Compose, CI/CD DevSecOps |
| Jose Leiton | Modelado de amenazas STRIDE y alcance Órdenes (Dockerfile, compose.yaml) |
