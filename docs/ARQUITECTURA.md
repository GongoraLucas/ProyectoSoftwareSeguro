# Diagrama de arquitectura de la solución DevSecOps

Entregable 5 del enunciado. Los diagramas están en Mermaid: GitHub los dibuja directamente al abrir este archivo.

> **Nota sobre Telegram.** El enunciado pide notificar con Telegram Bot API (`TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`). Este equipo usa **Slack Bot API** con el mismo diseño: `SLACK_BOT_TOKEN` y `SLACK_CHANNEL_ID` como GitHub Secrets, HTTPS, permiso mínimo (`chat:write`) y mensaje con los mismos campos.

## 1. Componentes y comunicación

```mermaid
flowchart LR
  subgraph LOCAL["Entorno de desarrollo (equipo local)"]
    DEV["Desarrollador<br/>rama feature/*"]
  end

  subgraph GH["GitHub (repositorio + rulesets)"]
    direction TB
    REPO[("Repositorio<br/>feature/* · dev · test · main")]
    RS["Repository Rulesets<br/>sin push directo · PR obligatorio<br/>check requerido: Control DevSecOps"]
    SEC[("GitHub Secrets<br/>SLACK_BOT_TOKEN<br/>SLACK_CHANNEL_ID")]
  end

  subgraph CI["GitHub Actions"]
    direction TB
    WF1["devsecops-pr.yml<br/>(evento pull_request)"]
    MODEL["Modelo de minería de datos<br/>JLScan (SEMMA) + scan_diff.py<br/>git diff → CLI → política"]
    ART[("Artefactos<br/>reportes-seguridad-prN<br/>JSON · HTML · resumen")]
    WF2["notificar-slack.yml<br/>(evento workflow_run, versión de main)"]
    WF3["registrar-version.yml<br/>(push a main → release)"]
  end

  SLACK["Slack Bot API<br/>chat.postMessage (HTTPS)"]
  TEAM["Equipo de desarrollo<br/>canal de Slack"]

  DEV -- "git push" --> REPO
  DEV -- "Pull Request" --> RS
  RS -- "dispara" --> WF1
  WF1 -- "ejecuta (CLI, códigos 0/1/2)" --> MODEL
  MODEL -- "genera" --> ART
  WF1 -- "estado de checks" --> RS
  WF1 -- "al terminar con fallo" --> WF2
  ART -- "descarga el reporte" --> WF2
  SEC -- "solo en este workflow" --> WF2
  WF2 -- "alerta saneada" --> SLACK
  SLACK --> TEAM
  RS -- "merge test → main" --> WF3
```

| Componente | Archivo / servicio | Responsabilidad |
| --- | --- | --- |
| Proyecto de microservicios | `apps/users`, `apps/products`, `apps/orders`, `gateway/` | Sistema analizado (NestJS + PostgreSQL + nginx). |
| Control de versiones | GitHub | Ramas `feature/*`, `dev`, `test`, `main` y trazabilidad de PR. |
| Protección de ramas | `scripts/setup-branch-protection.sh` | Rulesets: sin push directo, PR obligatorio, check requerido, sin force-push ni borrado. |
| Pipeline | `.github/workflows/devsecops-pr.yml` | Validación de ramas, modelo, compilación, pruebas, gate. |
| Modelo de minería de datos | `tools/jlscan/` + `.devsecops/scan_diff.py` | Detecta y clasifica (OWASP Top 10:2025 y API Security Top 10:2023) y devuelve 0/1/2. |
| Notificaciones | `.github/workflows/notificar-slack.yml` + `.devsecops/notify_slack.py` | Alerta a Slack; un fallo no cambia el bloqueo. |
| Versión estable | `.github/workflows/registrar-version.yml` | Release `v1.0.N` tras `test → main`. |

## 2. Flujo de ramas y protección

```mermaid
flowchart LR
  F["feature/*"] -- "PR permitido" --> D["dev"]
  D -- "PR permitido" --> T["test"]
  T -- "PR permitido" --> M["main"]

  F -. "bloqueado (E03)" .-> T
  F -. "bloqueado (E04)" .-> M
  D -. "bloqueado (E05)" .-> M
  X["push directo"] -. "rechazado (E11)" .-> D
  X -. "rechazado" .-> T
  X -. "rechazado" .-> M

  classDef ok fill:#d4f4dd,stroke:#2e7d32,color:#000;
  classDef prot fill:#e3f0ff,stroke:#1565c0,color:#000;
  classDef bad fill:#ffe0e0,stroke:#c62828,color:#000;
  class F ok
  class D,T,M prot
  class X bad
```

El job `flujo-ramas` valida origen y destino con `check_flow.py` usando la política de la **rama destino** (`policy.json`), no la del PR. También rechaza PR desde forks y cambios en `.github/`, `.devsecops/` y `tools/jlscan/` hechos por usuarios que no son mantenedores.

## 3. Pipeline de un Pull Request

```mermaid
flowchart TD
  EV["PR abierto o con commit nuevo<br/>(opened · synchronize · reopened)"] --> FL
  FL{"Validación de flujo de ramas<br/>y procedencia / integridad"}
  FL -- "combinación no permitida" --> BLK
  FL -- "permitida" --> PAR

  subgraph PAR["Jobs en paralelo"]
    direction LR
    A["Modelo JLScan<br/>git diff → CLI → política"]
    B["Compilación +<br/>pruebas unitarias"]
    C["Docker Compose:<br/>integración · API · autenticación"]
    D["Validación final (solo main):<br/>análisis completo · npm audit ·<br/>imágenes sin root · .env fuera del repo"]
  end

  A -- "código 0" --> G
  A -- "código 1 (vulnerabilidades)<br/>código 2 (error del modelo)" --> BLK
  B --> G
  C --> G
  D --> G
  A -.-> ART[("Artefacto de reportes")]
  G{"Control DevSecOps<br/>(check requerido)"}
  G -- "todo exitoso" --> OK["Merge habilitado"]
  G -- "algún control falló u omitido" --> BLK["Merge bloqueado"]
  BLK -. "workflow_run" .-> N["Notificar a Slack<br/>(si hay reporte con hallazgos o error)"]
```

Controles por rama (Tabla 2 del enunciado):

| Control | `dev` | `test` | `main` |
| --- | :-: | :-: | :-: |
| Validación de ramas | ✓ | ✓ | ✓ |
| Compilación | ✓ | ✓ | ✓ |
| Modelo de minería de datos | ✓ | ✓ | ✓ |
| Pruebas unitarias | ✓ | ✓ | ✓ |
| Pruebas de integración (servicios + BD) | ✓ | ✓ | ✓ |
| Pruebas funcionales, de API, autenticación y autorización | – | ✓ | ✓ |
| Validación final de seguridad | – | – | ✓ |
| Reportes como artefactos | ✓ | ✓ | ✓ |
| Notificación de vulnerabilidades | ✓ | ✓ | ✓ |

## 4. Secuencia de una integración rechazada (E02) y su corrección (E10)

```mermaid
sequenceDiagram
  autonumber
  actor Dev as Desarrollador
  participant GH as GitHub (PR + rulesets)
  participant CI as GitHub Actions (devsecops-pr)
  participant M as Modelo JLScan
  participant N as notificar-slack (main)
  participant S as Slack

  Dev->>GH: push feature/* y PR hacia dev
  GH->>CI: evento pull_request
  CI->>CI: valida ramas (feature/* → dev permitido)
  CI->>M: git diff + jlscan scan
  M-->>CI: hallazgos bloqueantes, código de salida 1
  CI->>CI: sube el reporte como artefacto
  CI-->>GH: Control DevSecOps = fallo (merge bloqueado)
  CI-->>N: workflow_run (conclusion = failure)
  N->>CI: descarga el artefacto del reporte
  N->>S: chat.postMessage con SLACK_BOT_TOKEN (HTTPS)
  S-->>Dev: alerta con repositorio, PR, commit, microservicio, severidad y enlace
  Dev->>GH: corrige y sube un commit nuevo
  GH->>CI: evento synchronize (nueva ejecución)
  CI->>M: nuevo análisis, código de salida 0
  CI-->>GH: Control DevSecOps = éxito (merge habilitado)
```

Si Slack falla (E12), `notify_slack.py` registra una advertencia y termina en 0: **el bloqueo del merge depende solo de `Control DevSecOps`**, no de la notificación.

## 5. Flujo del modelo de minería de datos (Figura 5)

```mermaid
flowchart LR
  P["Pull Request"] --> I["Identificar archivos y líneas<br/>modificadas (git diff)"]
  I --> E["jlscan scan (CLI)<br/>SEMMA: muestreo · exploración ·<br/>modificación · modelado · evaluación"]
  E --> C["Clasificación OWASP Top 10:2025<br/>y OWASP API Security Top 10:2023"]
  C --> F["Filtro por líneas del PR<br/>+ política de bloqueo<br/>(severidad ≥ ALTA, confianza ≥ 0.80,<br/>señal de riesgo)"]
  F --> R["Reporte JSON / HTML + resumen<br/>(commit, microservicio, archivo:línea,<br/>categoría, severidad, confianza,<br/>recomendación, resultado)"]
  R --> X{"Código de salida"}
  X -- "0 exitoso" --> OK["Check exitoso"]
  X -- "1 vulnerabilidades" --> B1["Merge bloqueado + alerta"]
  X -- "2 error de ejecución" --> B2["Bloqueo preventivo + alerta"]
```

## 6. Seguridad de las credenciales de notificación

```mermaid
flowchart LR
  PRC["Código del Pull Request<br/>(no confiable)"] -. "sin acceso" .-> SEC[("Secrets")]
  WFM["notificar-slack.yml<br/>versión de la rama por defecto"] -- "lee" --> SEC
  WFM -- "reporte tratado como dato<br/>(saneado, sin código fuente)" --> SL["slack.com/api (HTTPS)"]
```

- Los workflows de PR no usan secretos.
- El workflow de notificación se ejecuta con `workflow_run`, que siempre corre la versión de la rama por defecto.
- El reporte se sanea (caracteres de control, menciones, enlaces, longitud) y no se envían fragmentos de código.
