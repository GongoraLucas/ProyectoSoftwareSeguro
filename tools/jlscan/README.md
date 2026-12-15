# JLScan

CLI que analiza un proyecto de **microservicios** desde su directorio raíz y reporta
**posibles vulnerabilidades** clasificadas según **OWASP Top 10:2025** y
**OWASP API Security Top 10:2023**. La clasificación la hace un **modelo de minería de datos**
(scikit-learn) entrenado con la metodología **SEMMA**. No usa ningún LLM.

> Proyecto del Laboratorio 1 de *Desarrollo de Software Seguro* (ESPE).
> Los hallazgos son **potenciales**: requieren verificación humana. Nunca se declaran "confirmados".

## Qué hace

1. **Descubre** los microservicios (manifiesto, `Dockerfile` o `build.context` de compose), sus
   lenguajes y tecnologías.
2. **Fragmenta** el código (función/método) y las configuraciones (bloques) con su línea de inicio y fin.
3. **Extrae características**: TF-IDF de tokens, 57 señales de seguridad numéricas y metadatos.
4. **Clasifica con el modelo** en dos etapas: ¿el fragmento es vulnerable? y, si lo es, ¿a qué
   categorías OWASP pertenece? Si no hay evidencia suficiente → `PENDIENTE_REVISION`.
5. **Genera hallazgos** con 13 campos (servicio, archivo, línea, categoría Top 10 y API, CWE,
   descripción, confianza, severidad, recomendación, estado, evidencia…) y reportes en consola,
   JSON y HTML autocontenido.

### Lenguajes y archivos soportados

| Tipo | Soporte |
|---|---|
| Python, Java, TypeScript, JavaScript (`.py`, `.java`, `.ts`, `.js/.mjs/.cjs`) | tree-sitter (fallback `ast` en Python) |
| `application.yml/.yaml/.properties`, `Dockerfile`, `docker-compose.yml`, OpenAPI/Swagger, `package.json`, `pom.xml`, `build.gradle`, `requirements.txt`, `pyproject.toml` | parsers de configuración |

## Instalación

Requiere **Python 3.11** (el proyecto fija `>=3.11,<3.12`). Funciona igual en Linux y Windows.

**Linux / macOS**

```bash
git clone <url-del-repositorio> jlscan && cd jlscan
python3.11 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
jlscan version
```

**Windows (PowerShell)**

```powershell
git clone <url-del-repositorio> jlscan; cd jlscan
py -3.11 -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
jlscan version
```

> Si PowerShell bloquea la activación: `Set-ExecutionPolicy -Scope Process RemoteSigned`.

El modelo entrenado (`src/jlscan/models/jlscan_model.joblib`, 0.47 MB) viene versionado en el
repositorio y se instala con el paquete: **el escaneo nunca reentrena**. Sin `[dev]` se omiten
`pytest` y `ruff`.

## Uso

```bash
jlscan scan <RUTA> --standards owasp2025,api2023 --format json,html --output ./reportes
jlscan categories                # lista las 20 categorías del catálogo
jlscan version
```

Ejemplo con el proyecto de demostración incluido:

```bash
jlscan scan samples/demo-microservices --standards owasp2025,api2023 --format json,html --output ./reportes
```

| Opción | Efecto |
|---|---|
| `--standards` | `owasp2025`, `api2023` o ambos (separados por coma). Filtra categorías en hallazgos, cobertura y consola. |
| `--format` | `json`, `html` o ambos. Genera `<output>/analisis.json` y `<output>/analisis.html`. |
| `--output` | Directorio de reportes (se crea si no existe). |
| `--threshold F` | Umbral mínimo de probabilidad de vulnerabilidad. Solo puede **endurecer** el umbral del modelo (τ1 = 0.48). |
| `--explain` / `--max-explain N` | Añade explicaciones LIME (palabras que más pesaron) a los N primeros hallazgos (10 por defecto). Más lento. |
| `--include-tests` | Incluye carpetas y archivos de pruebas (por defecto se excluyen). |
| `--quiet` | Solo el resumen en consola, sin el bloque por hallazgo. |

**Códigos de salida:** `0` correcto (incluye proyecto sin archivos analizables, con aviso),
`1` no se pudo escribir el reporte, `2` modelo ausente/ilegible o ruta ilegible.

## Ejemplo de salida

Escaneo real de `samples/demo-microservices` (≈ 2 s):

```text
================================================================
JLSCAN - SECURITY SCAN
================================================================
Proyecto: demo-microservices
Estándares: owasp2025, api2023
Microservicios identificados: 4
  - api-gateway: javascript [Express], 3 archivos, 3 hallazgos
  - order-service: python [FastAPI], 4 archivos, 8 hallazgos
  - product-service: java [Spring Web, Spring Boot], 4 archivos, 9 hallazgos
  - user-service: typescript [NestJS], 6 archivos, 13 hallazgos
  - (raíz): —, 1 archivos, 4 hallazgos
Archivos analizados: 18
Hallazgos potenciales: 37
Por severidad: MEDIA 14, ALTA 12, CRITICA 11
Categorías no evaluadas por el modelo: 10

JLS-002  product-service
  Archivo: src/main/java/ec/nova/catalogo/ArticuloController.java
  Línea: 26
  OWASP Top 10: A05:2025
  OWASP API: —
  Problema: Posible problema de categoría Inyección (A05:2025). ... Señales observadas: sql_concat, sql_sink_call.
  Confianza del modelo: 1.00
  Severidad: CRITICA
  Estado: REQUIERE_VERIFICACION
```

El reporte HTML (`analisis.html`) es **autocontenido** (sin CDN, funciona sin conexión), con filtros
por servicio, categoría, severidad y estado. Ejemplos ya generados: `reports/demo/analisis.html` y
`reports/demo/analisis.json`.

**Confianza ≠ severidad.** La *confianza* es la probabilidad que da el modelo; la *severidad* sale
del catálogo de la categoría ajustada por contexto (puertos publicados, secretos, perfil de
producción…) y no usa la confianza.

## Cómo se construyó el modelo (SEMMA)

| Fase | Notebook | Qué contiene |
|---|---|---|
| Sample | `notebooks/01_sample.ipynb` | Fuentes (OWASP Benchmark, Juliet, Juice Shop, DVNA, Vulpy, 98 pares controlados), muestreo y dataset de 2 547 registros |
| Explore | `notebooks/02_explore.ipynb` | Distribuciones, calidad de datos y decisión de categorías evaluadas / no evaluadas |
| Modify | `notebooks/03_modify.ipynb` | Normalización, tokenización, señales, `ColumnTransformer`, ausencia de fuga |
| Model | `notebooks/04_model.ipynb` | Regresión logística, Random Forest y SVM lineal; búsqueda con `GroupKFold`; umbrales |
| Assess | `notebooks/05_assess.ipynb` | Métricas en test, errores, sobreajuste, ablación, LIME y hold-out |

Semilla global `42`; versiones fijadas en `pyproject.toml`; dataset procesado en
`data/processed/` y modelo en `src/jlscan/models/` versionados. Fuentes y licencias en
`docs/fuentes.md`; diccionario de datos en `docs/diccionario_datos.md`.

### Resultados en test (386 fragmentos, nunca usados para ajustar)

| Métrica | Valor |
|---|---|
| Etapa 1 (¿vulnerable?) — precisión / recall / F1 | 0.838 / 0.818 / 0.828 |
| Etapa 1 — ROC-AUC / PR-AUC | 0.913 / 0.929 |
| Etapa 2 (categorías, aislada) — F1 macro / micro | 0.857 / 0.968 |
| Cascada completa de la herramienta — F1 macro | 0.715 |

Todas las cifras salen de `reports/metrics_test.json`, generado por `scripts/evaluate.py`.

## Limitaciones (léelas antes de confiar en un reporte)

- **Es una herramienta de apoyo, no un veredicto.** Todo hallazgo es potencial
  (`REQUIERE_VERIFICACION` o `PENDIENTE_REVISION`) y debe revisarse a mano.
- **Solo 10 de las 20 categorías están evaluadas**: A01, A02, A04, A05, A06, A07, A08, A10, API4 y
  API8. Las otras 10 (A03, A09, API1, API2, API3, API5, API6, API7, API9, API10) no tuvieron datos
  suficientes: el modelo **no las asigna** y cada reporte las declara como no evaluadas. A08 y API4
  tienen soporte limitado.
- **La generalización es modesta.** En la demo propia, 12 de 18 vulnerabilidades plantadas con
  categoría evaluable fueron clasificadas bien (20 de 25 localizadas); entre las categorías API solo
  API8 acertó. En el proyecto público OWASP crAPI (hold-out) acertó 1 de 8 casos escaneables.
  Detalle y cifras en `docs/defensa/07_validacion.md`.
- **Falsos positivos.** Se marca mucho código benigno (p. ej. frontend React en crAPI); el dataset
  proviene en buena parte de plantillas sintéticas (Benchmark, Juliet) y el modelo se apoya en
  artefactos de ellas (ver LIME en `notebooks/05_assess.ipynb`).
- **Análisis estático por fragmento:** no sigue flujos entre archivos ni ejecuta la aplicación.
  Las categorías que requieren validación dinámica se marcan en el hallazgo.
- Solo lenguajes Python, Java, TypeScript/JavaScript y las configuraciones listadas; otros
  (p. ej. Go) se omiten con aviso.
- El CWE se informa solo cuando domina en la categoría; si no, queda `null` con una nota.

## Reglas de diseño

1. Sin LLM en ninguna parte (clasificación, características ni ejecución).
2. **El modelo clasifica, las reglas no**: las señales manuales solo aportan números y líneas de evidencia.
3. `jlscan scan` solo carga el modelo serializado; no reentrena.
4. Sin evidencia suficiente → `PENDIENTE_REVISION`; sin datos → categoría no evaluada.
5. Sin fuga entre train/val/test (dedup antes de partir, partición agrupada); la demo y crAPI son hold-out.

## Desarrollo

```bash
pytest -q && ruff check .
python scripts/download_sources.py   # descarga fuentes a data/raw/ (gitignored)
python scripts/build_dataset.py      # dataset y particiones
python scripts/train.py              # entrenamiento (Etapas 1 y 2)
python scripts/build_bundle.py       # umbrales y bundle serializado
python scripts/evaluate.py           # métricas en test
jupyter nbconvert --to notebook --execute --inplace notebooks/01_sample.ipynb
```

Los notebooks se escriben como fuentes `jupytext` en `notebooks/_src/` y se convierten con
`jupytext --to ipynb`. Cada notebook corre completo en menos de 10 min en 8 GB de RAM.

## Estructura

```
src/jlscan/   cli, catalog, parsing, features, model, scan, report, explain, models/
data/         controlled, mappings, processed (dataset + splits), holdout
scripts/      descarga, dataset, entrenamiento, evaluación, validación de la demo
notebooks/    01_sample … 05_assess
reports/      métricas, figuras, comparación de modelos, demo/, holdout/
samples/      demo-microservices (hold-out, 25 vulnerabilidades plantadas en EXPECTED.md)
docs/         fuentes, diccionario de datos, docs/defensa/
tests/
```
