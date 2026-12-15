# Pipeline DevSecOps de SecureShop

Detección automatizada de vulnerabilidades con el modelo de minería de datos **JLScan** en GitHub Actions, control estricto de ramas y alertas por **Slack**.

## 1. Componentes

| Archivo | Función |
| --- | --- |
| `.github/workflows/devsecops-pr.yml` | Pipeline de cada PR hacia `dev`/`test`/`main`. El job final **Control DevSecOps** resume todos los controles y es el único check requerido. |
| `.github/workflows/notificar-slack.yml` | Se dispara con `workflow_run` cuando el pipeline falla y envía la alerta a Slack. |
| `.github/workflows/registrar-version.yml` | Al integrarse `test → main` crea el tag/release `v1.0.<n>` (versión estable). |
| `.devsecops/check_flow.py` | Valida `feature/* → dev → test → main`, procedencia (sin forks) e integridad de archivos protegidos. |
| `.devsecops/scan_diff.py` | Identifica cambios con `git diff`, ejecuta `jlscan`, aplica la política y devuelve el código de salida 0/1/2. |
| `.devsecops/notify_slack.py` | Arma y envía el mensaje a Slack (saneado, sin código fuente; un fallo no afecta el bloqueo). |
| `.devsecops/policy.json` | Flujos permitidos, política de bloqueo, mapa de microservicios, rutas protegidas y mantenedores. |
| `tools/jlscan/` | Código y **modelo entrenado** (`models/jlscan_model.joblib`) de JLScan. En CI no se reentrena. |
| `scripts/setup-branch-protection.sh` | Crea los Repository Rulesets de `dev`, `test` y `main`. |
| `.github/CODEOWNERS` | Responsables de pipeline y modelo. |

## 2. Controles por etapa (Tabla 2 del enunciado)

| Control | Job | DEV | TEST | MAIN |
| --- | --- | :-: | :-: | :-: |
| Validación de ramas y procedencia | `flujo-ramas` | ✓ | ✓ | ✓ |
| Compilación (`npm run build`) | `compilacion-unitarias` | ✓ | ✓ | ✓ |
| Modelo de minería de datos (diff del PR) | `analisis-seguridad` | ✓ | ✓ | ✓ |
| Pruebas unitarias (26 pruebas Jest) | `compilacion-unitarias` | ✓ | ✓ | ✓ |
| Pruebas de integración (servicios + BD) | `pruebas-integracion` | ✓ | ✓ | ✓ |
| Funcionales, de API, autenticación/autorización (e2e) | `pruebas-integracion` | – | ✓ | ✓ |
| Validación final: análisis completo del proyecto, `npm audit`, procedencia `test`, imágenes sin root, `.env` fuera del repo | `control-final` + análisis completo | – | – | ✓ |
| Reportes como artefactos (30 días) | `analisis-seguridad` | ✓ | ✓ | ✓ |
| Notificación de vulnerabilidades | `notificar-slack.yml` | ✓ | ✓ | ✓ |

Cada commit nuevo en el PR (`synchronize`) vuelve a ejecutar todo. Los controles de seguridad corren en un job separado de las pruebas, así que ambos informan aunque uno falle.

## 3. Modelo y política de bloqueo

El CLI `jlscan scan` devuelve hallazgos **potenciales**. `scan_diff.py` los convierte en una decisión:

1. **Alcance (`--scope diff`)**: solo cuentan hallazgos cuyas líneas intersectan las líneas añadidas o modificadas por el PR (`git diff --unified=0 base...head`). `main` además ejecuta `--scope full` (todo el proyecto).
2. **Bloqueante** si: severidad ≥ `ALTA`, confianza ≥ 0.80, estado distinto de `PENDIENTE_REVISION` y al menos una **señal de riesgo** observada (`sql_concat`, `command_exec`, `hardcoded_secret`, `weak_hash`, `jwt_unverified`, …; lista en `policy.json`).
3. **Código de salida** (Tabla 1): `0` sin bloqueantes · `1` vulnerabilidades · `2` el modelo no pudo completarse (**falla cerrada**: cualquier excepción, timeout, reporte ilegible o `jlscan` ausente bloquea).

> **Por qué hay un filtro de señales.** Sobre el código actual, sin cambios, el modelo reporta 68 hallazgos (58 ALTA, 3 CRÍTICA), casi todos falsos positivos (p. ej. marca un `import`, una constante regex o un decorador de autenticación). Bloquear por severidad y confianza solamente impediría integrar cualquier cambio. Con la política anterior, el código actual da 0 bloqueantes, mientras que código con SQL concatenado, secretos incrustados, `md5` y `exec` con entrada de usuario se bloquea (verificado localmente). Es un criterio de ingeniería, no una garantía: **la ausencia de hallazgos no demuestra seguridad** y el modelo puede tener falsos negativos; por eso se complementa con pruebas de autorización, `npm audit` y revisión humana.

Se excluyen del escaneo de bloqueo `.github/`, `.devsecops/`, `tools/`, `docs/`, `postman/`, `db/` y los `.md`; esos archivos se protegen con CODEOWNERS y el check de integridad.

Cada ejecución guarda `analisis.json`/`analisis.html` (completos), `devsecops-resultado.json` (commit, microservicio, archivo y línea, categorías OWASP, severidad, descripción, confianza, recomendación y resultado general) y `resumen.md` (también en el resumen del job).

## 4. Notificaciones por Slack

El mensaje contiene: repositorio, desarrollador, commit, PR, rama origen → destino, microservicios afectados, nº de vulnerabilidades, categorías y severidades, estado y enlace a la ejecución de GitHub Actions. Si el modelo falla (código 2) también se avisa.

### Crear el webhook (una sola vez, con su cuenta de Slack)

1. Entre a <https://api.slack.com/apps> → **Create New App** → *From scratch* → nombre `DevSecOps Security Bot` → elija su workspace.
2. **Incoming Webhooks** → active *Activate Incoming Webhooks* → **Add New Webhook to Workspace** → elija el canal (p. ej. `#devsecops`) → **Allow**.
3. Copie la URL (`https://hooks.slack.com/services/T…/B…/…`) y guárdela como secreto:
   ```bash
   gh secret set SLACK_WEBHOOK_URL        # pegue la URL cuando la pida
   ```
   (o en GitHub: *Settings → Secrets and variables → Actions → New repository secret*). Nunca la ponga en el código.

### Medidas de seguridad (sección 4.5.2)

- La URL vive solo en GitHub Secrets (`SLACK_WEBHOOK_URL`, el equivalente de `TELEGRAM_BOT_TOKEN`/`CHAT_ID`; el webhook ya está atado a un canal). El permiso del webhook se limita a publicar en ese canal.
- Solo se acepta `https://hooks.slack.com/services/…`; la URL nunca se imprime y GitHub enmascara el secreto en los logs.
- La notificación corre en un workflow **`workflow_run`**, que siempre ejecuta la versión de `main`: el código de un PR no confiable no puede leer el secreto ni modificar quién lo recibe. Los workflows de PR no usan secretos.
- El reporte se trata como dato: se sanea (caracteres de control, `<@menciones>`, enlaces, longitud) y no se envían fragmentos de código. Repositorio, PR, ramas, autor, commit y enlace salen del evento de GitHub, no del reporte.
- Si Slack falla, `notify_slack.py` registra una advertencia y termina en 0: **el bloqueo del merge no depende de la notificación** (E12).
- Los reportes son artefactos del run (solo visibles para quienes tienen acceso al repositorio).

## 5. Protección de ramas

Creación (una vez, con `gh` autenticado como administrador y **después** de subir `main`, `dev` y `test`):

```bash
./scripts/setup-branch-protection.sh                    # 0 aprobaciones, para demostración individual
APPROVALS=1 CODE_OWNERS=true ./scripts/setup-branch-protection.sh   # recomendado con 2+ integrantes
```

Rulesets `protect-dev`, `protect-test` y `protect-main`: sin push directo (solo Pull Request), sin force-push ni borrado, check obligatorio **Control DevSecOps** con la rama actualizada, **sin actores con bypass**, descarte de aprobaciones al subir commits nuevos. La combinación de ramas permitida la valida el job `flujo-ramas` (que forma parte del check obligatorio), y la política que usa es la de la **rama destino**, no la del PR, para que un PR no pueda aflojarla. Los archivos del pipeline y del modelo solo los puede modificar un usuario listado en `pipeline_maintainers` (agregue ahí a su compañero) y requieren al responsable de `CODEOWNERS` si activó `CODE_OWNERS=true`.

**Limitación a explicar en la defensa:** un workflow de un PR se ejecuta desde su propia rama; la defensa real contra su manipulación es la revisión obligatoria de CODEOWNERS + que el check requerido no pueda omitirse. El check de integridad (`pipeline_maintainers`) es una capa adicional, no sustituye esa revisión.

## 6. Puesta en marcha (bootstrap)

`dev`, `test` y `main` aún no existen con estos archivos; los workflows deben estar en `main` antes de activar las protecciones (el de Slack se ejecuta desde la rama por defecto).

```bash
cd proyecto_microservicios/secureshop
git status                                   # revise los archivos nuevos

git add tools/ && git commit -m "feat(modelo): incorpora JLScan y el modelo entrenado en tools/jlscan"
git add .devsecops/ && git commit -m "feat(devsecops): analisis diferencial, validacion de flujo y notificacion Slack"
git add .github/ && git commit -m "ci: pipeline DevSecOps, notificacion Slack y registro de version"
git add README.md docs/DEVSECOPS.md scripts/setup-branch-protection.sh .gitignore \
  && git commit -m "docs: README, guia DevSecOps y script de proteccion de ramas"

git push origin main
git branch dev && git branch test && git push origin dev test
gh secret set SLACK_WEBHOOK_URL
./scripts/setup-branch-protection.sh
```

Desde aquí `main`, `dev` y `test` quedan protegidas: todo cambio entra por PR siguiendo el flujo.

## 7. Escenarios de validación (Tabla 3)

Plantilla de rama de trabajo (siempre desde `dev`): `git checkout dev && git pull && git checkout -b feature/<nombre>`. Cree los PR con `gh pr create --base <destino> --head <origen> --title … --body …` (o desde la web). Guarde capturas del PR, de la pestaña *Checks*, del resumen del job y del mensaje de Slack, y descargue los reportes (artefacto `reportes-seguridad-pr<N>`).

| ID | Cómo provocarlo | Resultado esperado |
| --- | --- | --- |
| **E01** | `feature/ajuste-doc`: cambie una línea de un `.md` o una constante inocua → PR a `dev`. | Todos los checks en verde, merge habilitado. |
| **E02** | `feature/reportes`: agregue `apps/orders/src/reports.service.ts` con el código de la sección 8 → PR a `dev`. | `Control DevSecOps` falla (código 1), merge bloqueado, alerta en Slack. |
| **E03** | `gh pr create --base test --head feature/ajuste-doc` | `flujo-ramas` falla: integración bloqueada. |
| **E04** | `gh pr create --base main --head feature/ajuste-doc` | Bloqueada. |
| **E05** | `gh pr create --base main --head dev` | Bloqueada. |
| **E06** | Con E01 ya integrado: `gh pr create --base test --head dev` | Controles en verde; promoción habilitada. |
| **E07** | `gh pr create --base main --head test` | Controles + validación final en verde; integración habilitada; se crea el release `v1.0.<n>`. |
| **E08** | Rama `feature/modelo-roto`: `echo corrupto > tools/jlscan/src/jlscan/models/jlscan_model.joblib` → PR a `dev`. | `jlscan` falla (código 2), bloqueo preventivo y alerta de error en Slack. |
| **E09** | Rama `feature/test-roto`: cambie un `expect(...)` en `apps/orders/src/orders.unit.spec.ts` → PR a `dev`. | `Compilación y pruebas unitarias` falla; integración bloqueada. |
| **E10** | En la rama de E02, corrija (elimine el archivo o use consultas parametrizadas) y `git push`. | El pipeline se ejecuta de nuevo y pasa a verde. |
| **E11** | `git checkout dev && git commit --allow-empty -m x && git push origin dev` | `remote: error: GH013 Repository rule violations`, operación rechazada. |
| **E12** | `gh secret set SLACK_WEBHOOK_URL --body 'https://hooks.slack.com/services/T000/B000/INVALIDO'`, luego repita E02. | La alerta falla con advertencia en el log del workflow *Notificar a Slack*, **pero el merge sigue bloqueado**. Restaure el secreto real después. |

**Importante:** GitHub asocia los checks al *commit*, no al PR. Para E03, E04 y E05 use una rama/commit distinto al del PR válido (p. ej. `feature/e03-prueba` con su propio commit); si dos PR comparten el mismo commit, el fallo de uno aparece también en el otro.

Los pasos completos (rama, commit, push) de cada escenario siguen el patrón:

```bash
git checkout dev && git pull
git checkout -b feature/ajuste-doc
# ... edite ...
git add -A && git commit -m "docs: ajuste de prueba E01"
git push -u origin feature/ajuste-doc
gh pr create --base dev --head feature/ajuste-doc --title "E01 ajuste" --body "Escenario E01"
```

## 8. Código vulnerable para E02 (solo para la demostración, nunca se integra)

```ts
// apps/orders/src/reports.service.ts
import { Injectable } from '@nestjs/common';
import { exec } from 'child_process';
import * as crypto from 'crypto';
import { DataSource } from 'typeorm';

const API_KEY = 'clave-demo-no-real-9f8e7d6c5b4a';
const DB_PASSWORD = 'admin123';

@Injectable()
export class ReportsService {
  constructor(private readonly ds: DataSource) {}

  async findByName(name: string) {
    return this.ds.query("SELECT * FROM orders WHERE customer = '" + name + "'");
  }

  hash(password: string) {
    return crypto.createHash('md5').update(password).digest('hex');
  }

  run(userCmd: string) {
    exec('ls ' + userCmd, (err, out) => console.log(out));
  }
}
```

Resultado verificado con el modelo: 3 hallazgos bloqueantes (secretos incrustados, concatenación SQL, ejecución de comandos) → código de salida 1.

## 9. Pruebas de los propios scripts

```bash
python3 -m unittest discover -s .devsecops/tests -v     # 8 pruebas (diff, política, flujo, Slack)
```

## 10. Limitaciones

- JLScan produce hallazgos potenciales, con falsos positivos y negativos; la política de la sección 3 prioriza que el flujo sea utilizable y se complementa con las demás pruebas.
- El código de `tools/jlscan` es una copia del repositorio del modelo; si el modelo se reentrena hay que copiar de nuevo `src/jlscan` (incluido `models/`).
- Las acciones de GitHub están fijadas por versión mayor (`@v4`/`@v5`); para endurecer más, fíjelas por SHA.
- Slack no tiene equivalente a "chat id"; el destino lo fija el webhook.

