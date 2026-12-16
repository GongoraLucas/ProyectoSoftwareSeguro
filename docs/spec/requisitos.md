# Especificación resumida — Backend V1 (fuente de verdad)

Resumen fiel del enunciado "Proyecto Integrador del Primer Parcial · Desarrollo Software Seguro (ESPE)".
Si algo no está aquí, NO es requisito.

## §1 Arquitectura
- Dos apps backend autónomas: se inician, detienen y despliegan por separado. Dos carpetas dentro de una sola app NO cuentan.
- Contenedores separados en `docker-compose.yml`. La BD y los volúmenes son infraestructura, no microservicios.
- AUTH es dueña exclusiva de la BD de identidad. STEGO tiene su propio almacenamiento de resultados y archivos.
- Flujo: cliente → AUTH (login) → JWT → cliente → STEGO (Bearer) → STEGO verifica el JWT → STEGO consulta a AUTH una decisión vigente → analiza o deniega.

## §2 Contrato de APIs (se permite el prefijo /api/v1 si se documenta)
| Servicio | Método | Ruta | Acceso |
|---|---|---|---|
| AUTH | POST | /api/auth/login | Público con rate limit |
| AUTH | GET | /api/auth/profile | Autenticado |
| AUTH | POST | /api/auth/logout | Autenticado |
| AUTH | POST, GET | /api/users | ADMIN |
| AUTH | PATCH | /api/users/:id | ADMIN |
| AUTH | POST, GET | /api/roles | ADMIN |
| AUTH | PATCH | /api/roles/:id | ADMIN |
| AUTH | POST | /api/user-roles | ADMIN |
| AUTH | DELETE | /api/user-roles/:id | ADMIN |
| AUTH | POST | /internal/authorization/check | Solo STEGO autenticado |
| STEGO | POST | /api/steganography/analyze | ADMIN o ANALYST |
| STEGO | GET | /api/steganography/results/:id | RBAC + propiedad |

Códigos: 401 auth ausente o inválida · 403 sin permiso · 413 carga excesiva · 415 formato no admitido. Todo documentado en OpenAPI.

## §3 Modelo de datos (AUTH)
- `users`: id UUID PK, username UNIQUE, email UNIQUE, password_hash, status (active|inactive), created_at, updated_at.
- `roles`: id UUID PK, name UNIQUE, description, status, created_at, updated_at.
- `user_roles`: id UUID PK, user_id FK, role_id FK, assigned_at, **UNIQUE(user_id, role_id)**.
- Decisión del equipo: `permissions` (id, name UNIQUE, description) y `role_permissions` (role_id FK, permission_id FK, UNIQUE), cargadas por seed.
- Prohibido: roles solo en memoria o como constantes de la aplicación. `synchronize: false`; el esquema se crea con migraciones.

## §4 Autenticación
- Login contra usuarios persistidos; argon2id; mensaje genérico ante error (no revelar si el usuario existe).
- JWT firmado RS256, `exp` corto (≤ 15 min), claims `sub` (user id), `iss`, `aud`, `jti`, `iat`. Sin roles como fuente de autorización.
- Logout: el `jti` va a `revoked_tokens` hasta su expiración; los guards lo rechazan.
- Rate limit en el login.

## §5 RBAC — matriz de roles
| Permiso | ADMIN | ANALYST | USER |
|---|---|---|---|
| profile.read | ✓ | ✓ | ✓ |
| users.manage | ✓ | | |
| roles.manage | ✓ | | |
| user_roles.manage | ✓ | | |
| steganography.analyze | ✓ | ✓ | |
| steganography.results.read_own | ✓ | ✓ | |
| steganography.results.read_any | ✓ | | |

- Un permiso se concede solo si: el usuario existe y está activo, tiene una asignación en `user_roles`, el rol está activo y el rol tiene el permiso.
- Quitar una asignación tiene efecto inmediato aunque el JWT siga vigente (T07).

## §6 Integración segura AUTH ↔ STEGO
- STEGO verifica el JWT localmente (firma RS256 con la clave pública, `iss`, `aud`, `exp`) → si falla: 401 sin llamar a AUTH.
- Luego `POST {AUTH_INTERNAL_URL}/internal/authorization/check` con la cabecera `X-Service-Token`:
  - request: `{ "subject_token": "<JWT>", "action": "steganography.analyze", "resource_id": null }`
  - response: `{ "subject_id": "<uuid>", "action": "...", "allowed": true|false, "reason": "..." }`
- AUTH revalida el JWT (incluida la revocación por jti) y las asignaciones actuales.
- Fallo de red, timeout, respuesta no 200 o cuerpo inválido → STEGO deniega (503 si AUTH no responde) y NO procesa el archivo.
- STEGO nunca lee la BD de AUTH, no guarda contraseñas ni tiene la clave privada, y no acepta permisos enviados por el cliente.

## §7 STEGO — análisis
- Entrada: `multipart/form-data`, campo `file`. Formatos: PNG y BMP.
- Validar: extensión, magic bytes reales, Content-Type, tamaño máximo (413), límite de píxeles (decompression bomb), integridad de la imagen. Formato no admitido → 415.
- Técnica: análisis estadístico LSB (chi-cuadrado). Parámetros justificados y documentados.
- Clasificación: `sin_indicios` | `sospechoso` | `no_concluyente` | `error`. "Sospechoso" es un indicio, no una prueba.
- Registro por análisis: analysis_id, user_id, filename (saneado), sha256, technique, indicators, created_at, status, action (rechazo|cuarentena|advertencia), limitations.
- Archivos: nunca se ejecutan ni se exponen públicamente; se guardan con un nombre UUID fuera de cualquier ruta servida; se eliminan o se ponen en cuarentena según la política.
- Respuesta de ejemplo:
```json
{"analysis_id":"<uuid>","user_id":"<uuid>","filename":"muestra.png","sha256":"<hex>",
 "technique":"lsb_chi_square","status":"sospechoso",
 "indicators":{"p_value_max":0.98,"threshold":0.95},"action":"cuarentena",
 "limitations":"Resultado indicativo, no concluyente"}
```
- `GET /results/:id`: el dueño con read_own, o un ADMIN con read_any. Para un análisis ajeno sin permiso → 403, o 404 para no revelar su existencia (documentar la decisión).

## §8 Infraestructura
- `docker-compose.yml` con postgres, auth y stego; límites de CPU y memoria; healthchecks; usuarios no-root; volúmenes para la BD y para los datos de STEGO.
- `.env.example` por servicio sin secretos reales. Migraciones o scripts para la BD de AUTH.

## §9 Escenarios mínimos de prueba
| ID | Escenario | Esperado |
|---|---|---|
| T01 | Iniciar y detener AUTH y STEGO por separado | Procesos y APIs autónomos |
| T02 | Login con contraseña válida e inválida | JWT firmado / rechazo |
| T03 | STEGO sin JWT, con JWT manipulado o vencido | 401 |
| T04 | Usuario con rol USER intenta analizar | 403 |
| T05 | Dos roles a un usuario; un rol a dos usuarios | N:M persistida |
| T06 | Repetir una asignación usuario–rol | Sin duplicado (409) |
| T07 | Retirar un rol y reusar un JWT vigente | Nueva operación denegada |
| T08 | AUTH inaccesible | STEGO no procesa |
| T09 | Imagen original vs. imagen con carga LSB | Métricas, clasificación y limitaciones |
| T10 | Archivo inválido, corrupto o muy grande | Rechazo seguro |
| T11 | Consultar un análisis ajeno | Denegado |
| T12 | Revisar bitácoras | Trazabilidad sin secretos ni JWT completos |

Demo de la sustentación: crear un usuario con 2 roles, asignar un rol a 2 usuarios, login, petición a STEGO con el JWT, denegaciones (sin token, token inválido, sin privilegio), revocación con el mismo JWT, AUTH caída, análisis de la imagen de referencia y de la imagen con datos ocultos.

## §10 Entregables de documentación
Formato decidido: Markdown en `docs/` + diagramas PlantUML en `docs/diagrams/` (la conversión a DOCX/PDF es opcional).
README (clonar, configurar, levantar) · diagrama de arquitectura con límites de confianza · diagrama ER N:M · explicación de JWT, RBAC y la verificación de roles vigentes · matriz de roles · OpenAPI de ambos servicios · justificación del detector, sus formatos y limitaciones · matriz de activos, amenazas, vulnerabilidades, riesgos y controles (Zero Trust, Secure by Design, Shift Left; ISO/IEC 27001 y 27034 como referencia, sin afirmar cumplimiento) · resultados de pruebas · colección REST · muestras · logs depurados.

## §11 Contrato concreto (decisión del equipo · Postman y docs dependen de esto)
Puertos expuestos al host: AUTH `http://localhost:3000`, STEGO `http://localhost:8000`. Dentro de Docker: `http://auth:3000`.
Política de contraseñas: mínimo 12 caracteres. Errores AUTH: `{ "statusCode": n, "message": "..." }`. Errores STEGO: `{ "detail": "..." }`.

| Método y ruta | Cuerpo de entrada | Respuesta OK | Errores |
|---|---|---|---|
| GET /health (ambos) | — | 200 `{status:"ok"}` | — |
| POST /api/auth/login | `{username, password}` | 200 `{access_token, token_type:"Bearer", expires_in}` | 400, 401 genérico, 429 |
| GET /api/auth/profile | — | 200 `{id, username, email, status, roles:[name]}` | 401 |
| POST /api/auth/logout | — | 204 (jti revocado) | 401 |
| GET /api/users | — | 200 `[{id, username, email, status, created_at, updated_at, roles:[{assignment_id, role_id, name}]}]` | 401, 403 |
| POST /api/users | `{username, email, password}` | 201 usuario (sin hash) | 400, 409 |
| PATCH /api/users/:id | `{email?, status?, password?}` | 200 usuario | 400, 404 |
| GET /api/roles | — | 200 `[{id, name, description, status}]` | 401, 403 |
| POST /api/roles | `{name, description}` | 201 rol | 400, 409 |
| PATCH /api/roles/:id | `{description?, status?}` | 200 rol | 400, 404 |
| POST /api/user-roles | `{user_id, role_id}` | 201 `{id, user_id, role_id, assigned_at}` | 400, 404, 409 |
| DELETE /api/user-roles/:id | — | 204 | 404 |
| POST /internal/authorization/check | cabecera `X-Service-Token`; `{subject_token, action, resource_id}` | 200 `{subject_id, action, allowed, reason, can_read_any}` | 401 servicio inválido |
| POST /api/steganography/analyze | multipart, campo `file` | 200 (forma de §7) | 401, 403, 413, 415, 422, 503 |
| GET /api/steganography/results/:id | — | 200 (forma de §7) | 401, 403, 404, 503 |

- `action` admitidas: `steganography.analyze`, `steganography.results.read`. Una acción desconocida → `allowed:false, reason:"unknown_action"`.
- `reason` posibles: `active_role_grants_permission`, `no_active_role_grants_permission`, `user_inactive`, `token_revoked`, `invalid_subject_token`, `unknown_action`.
- Análisis ajeno sin `read_any` → **404** (no revela si existe).
- Límites por defecto: `MAX_UPLOAD_BYTES = 5 MiB`, `MAX_PIXELS = 16 000 000`, timeout hacia AUTH = 3 s, `JWT_TTL_SECONDS = 900`.
- Usuarios de demo (los crea la colección Postman): `ana` (ANALYST + USER), `beto` (ANALYST), `carla` (USER).
