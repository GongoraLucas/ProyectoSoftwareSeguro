# Backend V1 · Salas de Chat Seguras

Proyecto Integrador del Primer Parcial · Desarrollo de Software Seguro · ESPE.

Dos microservicios REST independientes:

- **AUTH** (`auth-service/`, NestJS + PostgreSQL): usuarios, roles N:M, login con argon2id, JWT RS256 y autorización RBAC vigente.
- **STEGO** (`stego-service/`, FastAPI + SQLite): validación de imágenes PNG/BMP y detección de esteganografía LSB por chi-cuadrado, solo tras una decisión de autorización de AUTH.

## Requisitos

- Docker y Docker Compose v2
- `openssl` (para generar las claves)
- Python 3.12 (solo para generar muestras y ejecutar tests de STEGO fuera de Docker)
- Node.js 22 + `npx` (solo para tests de AUTH y newman fuera de Docker)

## Puesta en marcha

```bash
git clone <URL_DEL_REPO> && cd <repo>

# 1. Claves RSA (quedan en keys/, ignorado por git)
./scripts/gen-keys.sh

# 2. Variables de entorno
cp .env.example               .env                 # DB_USER, DB_NAME, DB_PASSWORD (postgres y AUTH)
cp auth-service/.env.example  auth-service/.env
cp stego-service/.env.example stego-service/.env
#    Editar: DB_PASSWORD en .env (raíz); ADMIN_PASSWORD en auth-service/.env;
#    el MISMO SERVICE_TOKEN en auth-service/.env y stego-service/.env
#    (generar con: openssl rand -hex 32)

# 3. Levantar
docker compose up -d --build
docker compose ps

# 4. Migraciones y seed de AUTH
docker compose exec auth npm run migration:run
docker compose exec auth npm run seed      # idempotente: roles, permisos §5 y admin desde env

# 5. Muestras de imágenes (necesita numpy/Pillow: usa el venv de STEGO,
#    p. ej. `python3.12 -m venv stego-service/.venv && stego-service/.venv/bin/pip install -r stego-service/requirements.txt`)
stego-service/.venv/bin/python scripts/make_samples.py
```

| Servicio | URL | Documentación |
|---|---|---|
| AUTH | http://localhost:3000 | http://localhost:3000/api/docs |
| STEGO | http://localhost:8000 | http://localhost:8000/docs |

## Pruebas

```bash
./scripts/test-db.sh up   # Postgres desechable en 127.0.0.1:5433 para las e2e de AUTH
cd auth-service  && npm ci && npm run test && npm run test:e2e
cd stego-service && python -m venv .venv && . .venv/bin/activate && pip install -r requirements-dev.txt && pytest -q
npx newman run postman/backend-v1.postman_collection.json -e postman/local.postman_environment.json --working-dir .
```

Postman: importar `postman/backend-v1.postman_collection.json`, `postman/backend-v1-manual.postman_collection.json` y `postman/local.postman_environment.json`, y poner en `admin_password` el valor de `ADMIN_PASSWORD`.

## Flujo de trabajo DevSecOps

El trabajo avanza mediante Pull Requests; no se hacen cambios directamente en `dev`, `test` ni `main`. El flujo obligatorio es:

Antes de comenzar, el repositorio debe tener las ramas `dev`, `test` y `main`, y sus reglas de protección configuradas por un administrador. Para configurarlas se puede usar `./scripts/setup-branch-protection.sh`; los detalles están en [docs/DEVSECOPS.md](docs/DEVSECOPS.md).

```mermaid
flowchart LR
  F["feature/mi-cambio"] -->|"Pull Request"| D["dev"]
  D -->|"Pull Request"| T["test"]
  T -->|"Pull Request"| M["main"]
  F -.-> C["Checks y reporte de seguridad"]
  D -.-> C
  T -.-> C
  M -.-> C
  M --> R["Release v1.0.N"]
```

### 1. Crear una rama de trabajo

Partir siempre de la rama `dev` actualizada y crear una rama `feature/*`:

```bash
git checkout dev
git pull origin dev
git checkout -b feature/descripcion-del-cambio

# Hacer y probar los cambios; luego guardarlos en Git.
git add .
git commit -m "feat: describe el cambio"
git push -u origin feature/descripcion-del-cambio
```

Cada `push` nuevo a la rama vuelve a ejecutar los controles del Pull Request.

### 2. Integrar de `feature/*` a `dev`

En GitHub, crear un Pull Request con **base `dev`** y **compare `feature/descripcion-del-cambio`**. Revisar la pestaña **Checks** y esperar a que el check requerido **Control DevSecOps** termine correctamente. En esta etapa se validan el flujo e integridad de ramas, JLScan sobre los cambios del PR, compilación y pruebas unitarias, y pruebas de integración de AUTH con la base de datos.

Cuando todos los controles estén en verde, revisar y hacer *merge* del PR. Si falla, abrir el resumen del job para ver el motivo, corregir la rama `feature/*` y volver a subir los cambios.

### 3. Promover `dev` a `test`

Crear otro Pull Request, ahora con **base `test`** y **compare `dev`**. Esta etapa vuelve a ejecutar el análisis y las pruebas; además incluye las pruebas funcionales/e2e y la integración de los servicios con Docker Compose y la colección Postman. Hacer *merge* únicamente cuando **Control DevSecOps** esté en verde.

### 4. Promover `test` a `main`

Crear el último Pull Request con **base `main`** y **compare `test`**. Además de los controles anteriores, la validación final de `main` ejecuta el análisis de seguridad completo, `npm audit`, comprueba que `.env` no esté versionado y verifica que las imágenes de los servicios no corran como `root`. Tras aprobar y hacer *merge*, el workflow de versiones crea un release `v1.0.N`.

### Dónde visualizar los resultados

- **Pull Request → Checks:** estado de cada control y resultado final de **Control DevSecOps**.
- **Detalles del job “Modelo de minería de datos (JLScan)” → resumen:** hallazgos que bloquean la integración, o el motivo del bloqueo preventivo si el análisis no pudo completarse.
- **Pull Request → Checks → ejecución del workflow → Artifacts:** descargar `reportes-seguridad-pr<N>` y abrir `analisis.html` para explorar el reporte; `analisis.json` contiene los datos estructurados.
- **Pestaña Actions:** historial de ejecuciones de los workflows. En fallos con reporte de seguridad, el workflow de notificación también puede enviar una alerta a Slack.
- **Pestaña Releases:** versión creada al integrar `test` en `main`.

El merge queda bloqueado si falla u omite un control requerido. La configuración de protección de ramas y la política completa están descritas en [docs/DEVSECOPS.md](docs/DEVSECOPS.md).

## Documentación

| Documento | Contenido |
|---|---|
| [01 Arquitectura](docs/01-arquitectura.md) | Componentes, límites de confianza, despliegue y recursos |
| [02 Modelo de datos](docs/02-modelo-datos.md) | ER y relación N:M |
| [03 Seguridad JWT y RBAC](docs/03-seguridad-jwt-rbac.md) | JWT, roles vigentes, matriz de roles, servicio a servicio |
| [04 APIs](docs/04-api.md) | Endpoints, ejemplos, OpenAPI |
| [05 Detector](docs/05-detector-esteganografia.md) | Chi-cuadrado, parámetros, resultados y limitaciones |
| [06 Matriz de riesgos](docs/06-matriz-riesgos.md) | Activos, amenazas, controles, ZT/SbD/SL, ISO 27001/27034 |
| [07 Pruebas](docs/07-pruebas-evidencias.md) | Trazabilidad T01–T12 y evidencias |
| [08 Sustentación](docs/08-guia-sustentacion.md) | Guion de la demo y preguntas frecuentes |

Diagramas en PlantUML: `docs/diagrams/*.puml` → `./scripts/render-diagrams.sh`.
Exportar la documentación a DOCX o PDF (opcional): `./scripts/export-docs.sh`.

## Estructura

```
auth-service/     NestJS · AUTH
stego-service/    FastAPI · STEGO
docs/             documentación, diagramas PlantUML, OpenAPI exportada, evidencias
postman/          colecciones y entorno
samples/          imágenes de prueba (generadas con scripts/make_samples.py)
scripts/          claves, muestras, diagramas, exportación
keys/             claves RSA (no versionadas)
```

## Referencias

ISO/IEC 27001:2022 · ISO/IEC 27034-1:2011 · OWASP ASVS 5.0 · OWASP File Upload Cheat Sheet · RFC 7519 · RFC 7517 · RFC 8725 · NIST SP 800-207 · Westfeld y Pfitzmann (2000), *Attacks on Steganographic Systems*.
