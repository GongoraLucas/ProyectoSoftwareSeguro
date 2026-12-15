# SecureShop: microservicio de Órdenes

Este repositorio contiene el microservicio de **Órdenes** de SecureShop, junto con **Usuarios**, **Productos**, sus bases de datos PostgreSQL y un **API Gateway**. Las amenazas se analizaron con **STRIDE**, cada una está asociada a un **CWE** y tiene un control implementado y una prueba automatizada que lo verifica.

**Tecnologías:** NestJS 11 · TypeScript · PostgreSQL 16 · TypeORM · nginx · Docker Compose · Jest.

| Documento | Contenido |
| --- | --- |
| [`docs/STRIDE.md`](docs/STRIDE.md) | Alcance, actores, activos, puntos de entrada, dependencias, límites de confianza, **matriz STRIDE (21 amenazas)** y principios. |


---

## 1. Integrantes

| Integrante | Aportes |
| --- | --- |
| Lucas Góngora  |  Usuarios y Productos, esquemas y seeds de las bases, Docker Compose, CI_ |
| Jose Leiton | Modelado de amenazas STRIDE y alcance Ordenes (Dockerfile, compose.yaml) | 

---

## 2. Requisitos

| Herramienta | Versión | Comprobar |
| --- | --- | --- |
| Docker con Compose v2 | Docker 24 o superior | `docker --version` y `docker compose version` |
| Git | cualquiera | `git --version` |
| Node.js 22 *(opcional)* | solo si quiere ejecutar las pruebas unitarias fuera de Docker | `node --version` |

El puerto **8080** debe estar libre. Puede cambiarlo con `GATEWAY_PORT` en `.env`.

> En Windows use **Git Bash** o **WSL** para los comandos de este README. Si prefiere PowerShell, la [sección 4.2](#42-ejecutar-los-seeds-a-mano-cualquier-sistema) tiene los comandos de seed uno por uno.

---


## 3. Paso a paso desde una base vacía

### Paso 1: Clonar el repositorio

```bash
git clone <URL-DEL-REPOSITORIO> secureshop-microservicios-ordenes
cd secureshop-microservicios-ordenes
```

### Paso 2: Crear el `.env`

```bash
cp .env.example .env
```

`.env.example` solo contiene valores **de demostración**. El `.env` está en `.gitignore` y nunca se sube. Sin `.env`, Compose se detiene con el mensaje `Falta .env`.

### Paso 3: Construir y levantar el entorno

```bash
docker compose up -d --build --wait
```

- La primera vez tarda unos minutos porque compila las imágenes.
- `--wait` espera a que los 7 contenedores estén `healthy`. Las bases se crean vacías y ejecutan automáticamente `db/<servicio>/init/`.
- Para comprobarlo:

```bash
docker compose ps
```

Resultado esperado: 7 servicios en estado `Up (healthy)`. Solo `gateway` publica un puerto: `0.0.0.0:8080->8080/tcp`.

### Paso 4: Ejecutar los seeds

#### 4.1 Con el script (Linux, macOS, Git Bash o WSL)

```bash
./scripts/seed.sh
```

#### 4.2 Ejecutar los seeds a mano (cualquier sistema)

El **orden es obligatorio**: las órdenes de ejemplo referencian a usuarios y productos de los otros dos servicios.

```bash
# 1) Usuarios: roles y usuarios de prueba
docker compose exec -T users-db    sh -c 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -f /seed/seed.sql'
# 2) Productos: catálogo con los precios que usan las órdenes
docker compose exec -T products-db sh -c 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -f /seed/seed.sql'
# 3) Órdenes: órdenes de ejemplo coherentes con 1) y 2)
docker compose exec -T orders-db   sh -c 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -f /seed/seed.sql'
```

Los seeds son **idempotentes**: se pueden ejecutar varias veces sin duplicar datos. Al terminar, cada uno muestra una tabla con lo que cargó. Resultado esperado: 6 usuarios, 5 productos y 3 órdenes. La salida completa está en [`docs/evidencias/01-entorno-y-seeds.txt`](docs/evidencias/01-entorno-y-seeds.txt).

### Paso 5: Ejecutar las pruebas

```bash
# Pruebas unitarias (no necesitan el entorno levantado ni Node instalado)
docker compose --profile test run --rm --no-deps tests npm test

# Pruebas e2e (necesitan los pasos 3 y 4): HTTP por el gateway + SQL directo con orders_app
docker compose --profile test run --rm tests
```

| Suite | Resultado esperado | Qué cubre |
| --- | --- | --- |
| Unitarias | `Tests: 26 passed, 26 total` | Cálculo decimal, validación de respuestas de las dependencias, tiempo límite, IDOR, roles, separación de funciones, bloqueo por fuerza bruta, redacción de secretos. |
| e2e | `Tests: 68 passed, 68 total` | Creación válida, rechazos por autorización y por datos inválidos, aprobación con separación de funciones, restricciones aplicadas en la base, reversión de transacción, mínimo privilegio, límites de recursos. |

Con Node 22 en su máquina también puede ejecutar `npm ci && npm test` para las unitarias.

> El gateway limita `/api/auth/*` a 30 solicitudes por minuto por IP, y la última prueba e2e provoca ese límite a propósito. Si repite las e2e enseguida, el login espera y reintenta solo: puede tardar hasta 1 minuto más.

#### Pruebas con Postman

Las mismas verificaciones también se pueden hacer por HTTP con la colección [`postman/SecureShop-Evaluacion.postman_collection.json`](postman/SecureShop-Evaluacion.postman_collection.json). Necesita los pasos 3 y 4 (entorno levantado y seeds cargados). Todas las solicitudes pasan por el gateway (`{{baseUrl}}` = `http://localhost:8080/api`) y las variables ya vienen definidas en la colección.

**Desde la aplicación Postman:**

1. *Import* → elija el archivo de la colección.
2. Abra la colección → *Run* → ejecútela **en orden** (la carpeta 0 inicia sesión y guarda los tokens que usan las demás).

**Desde la terminal** (con Node instalado, usando [newman](https://www.npmjs.com/package/newman), el ejecutor de colecciones de Postman):

```bash
npx newman run postman/SecureShop-Evaluacion.postman_collection.json
```

Resultado esperado: `requests 85 | failed 0` y `assertions 163 | failed 0`. La colección se puede ejecutar varias veces seguidas: cada ejecución crea sus propias órdenes.

| Carpeta | Qué prueba |
| --- | --- |
| 0. Autenticación | Inicia sesión con cada usuario de demostración (incluido el usuario CLIENTE + OPERADOR) y guarda sus tokens |
| 1. Órdenes: flujo funcional | Creación válida, listado y consulta de órdenes |
| 2. Seguridad | Sin token, token falsificado o caducado, rol incorrecto, orden ajena (Zero Trust y mínimo privilegio) |
| 3. Integridad | Rechazo de datos inválidos en el backend (cantidades, formatos, ítems vacíos o repetidos, precio o total enviados por el cliente, cuerpo demasiado grande) |
| 4. Consistencia entre servicios | Productos inexistentes o inactivos, precio conservado y estado final sin cambios tras los rechazos |
| 5. Usuarios y Productos | Operaciones de los otros dos microservicios |
| 6. Auditoría y correlación | `X-Request-Id` válido se respeta y uno con inyección se reemplaza; las respuestas no revelan `X-Powered-By` |
| 7. Separación de funciones [E5] | Un usuario con los roles CLIENTE y OPERADOR no puede aprobar ni rechazar su propia orden (`403`); otro operador sí (`200`); una orden ya revisada da `409` |

> La aplicación directa de restricciones de la base (CHECK, UNIQUE, FK, triggers) y la reversión de transacciones no se pueden probar por HTTP, porque las bases no publican puertos. Eso lo cubren las pruebas e2e de arriba (`test/database.e2e-spec.ts`). Si ejecuta Postman justo después de las e2e, el login puede responder `429` durante 1 minuto por el límite de `/api/auth/*`: espere y vuelva a ejecutar.

### Paso 6: Consultar los endpoints de Órdenes

Consulte la [sección 6](#6-ejemplos-de-solicitudes-y-respuestas). Antes, defina estas variables:

```bash
G=http://localhost:8080/api
```

### Paso 7: Apagar o volver a empezar

| Quiero… | Comando |
| --- | --- |
| Parar y conservar los datos | `docker compose down` |
| Parar y **borrar las bases** (volver a la base vacía) | `docker compose down -v` |
| Empezar de cero | `docker compose down -v && docker compose up -d --build --wait && ./scripts/seed.sh` |

---

## 5. Credenciales y datos de demostración

> Estas credenciales son **exclusivamente de demostración** y vienen de `db/users/seed/seed.sql`.

| Usuario | Contraseña | Rol | Id |
| --- | --- | --- | --- |
| `admin@secureshop.test` | `Admin#2026Demo` | ADMIN | `a0000000-0000-4000-8000-000000000001` |
| `operador@secureshop.test` | `Operador#2026Demo` | OPERADOR | `a0000000-0000-4000-8000-000000000002` |
| `ana@secureshop.test` | `Cliente#2026Demo` | CLIENTE | `a0000000-0000-4000-8000-000000000003` |
| `luis@secureshop.test` | `Cliente#2026Demo` | CLIENTE | `a0000000-0000-4000-8000-000000000004` |
| `inactivo@secureshop.test` | `Cliente#2026Demo` | CLIENTE **desactivado** | `a0000000-0000-4000-8000-000000000005` |
| `dual@secureshop.test` | `Cliente#2026Demo` | CLIENTE **y** OPERADOR (prueba de separación de funciones) | `a0000000-0000-4000-8000-000000000006` |

| Producto (id `b0000000-0000-4000-8000-00000000000N`) | SKU | Precio | Activo |
| --- | --- | --- | --- |
| N=1 Laptop 14 pulgadas | `LAP-001` | 899.99 | sí |
| N=2 Mouse inalámbrico | `MOU-001` | 19.90 | sí |
| N=3 Teclado mecánico | `KEY-001` | 45.50 | sí |
| N=4 Monitor 24 pulgadas | `MON-001` | 179.00 | sí |
| N=5 Producto descontinuado | `OLD-001` | 10.00 | **no** |

| Orden | Cliente | Ítems | Total |
| --- | --- | --- | --- |
| `c0000000-0000-4000-8000-000000000001` | Ana | 1 × LAP-001 (899.99) + 2 × MOU-001 (19.90) | 939.79 |
| `c0000000-0000-4000-8000-000000000002` | Luis | 1 × KEY-001 (45.50) + 1 × MON-001 (179.00) | 224.50 |
| `c0000000-0000-4000-8000-000000000003` | Ana | 3 × MOU-001 (19.90) | 59.70 |

---

## 6. Ejemplos de solicitudes y respuestas

Todas las solicitudes pasan por el gateway: `http://localhost:8080/api`. Las respuestas siguientes son reales y están en [`docs/evidencias/03-ejemplos-solicitudes.txt`](docs/evidencias/03-ejemplos-solicitudes.txt).

### 6.1 Obtener un token (login)

```bash
G=http://localhost:8080/api
ANA=$(curl -s -X POST $G/auth/login -H 'content-type: application/json' \
  -d '{"email":"ana@secureshop.test","password":"Cliente#2026Demo"}' | sed -E 's/.*"accessToken":"([^"]+)".*/\1/')
OPE=$(curl -s -X POST $G/auth/login -H 'content-type: application/json' \
  -d '{"email":"operador@secureshop.test","password":"Operador#2026Demo"}' | sed -E 's/.*"accessToken":"([^"]+)".*/\1/')
```

Respuesta del login (`200`): `{"accessToken":"eyJ...","tokenType":"Bearer","expiresIn":"15m","roles":["CLIENTE"]}`. El token dura 15 minutos.

### 6.2 Crear una orden (`POST /orders`, rol CLIENTE)

El cliente envía **solo** `productId` y `quantity`. El precio, los subtotales y el total los calcula el servidor.

```bash
curl -s -i -X POST $G/orders -H 'content-type: application/json' -H "Authorization: Bearer $ANA" \
  -H 'X-Request-Id: demo-orden-0001' \
  -d '{"items":[{"productId":"b0000000-0000-4000-8000-000000000001","quantity":1},
               {"productId":"b0000000-0000-4000-8000-000000000002","quantity":2}]}'
```

```
HTTP/1.1 201 Created
X-Request-Id: demo-orden-0001
{"id":"<uuid generado>","customerId":"a0000000-0000-4000-8000-000000000003","total":"939.79","createdAt":"…",
 "items":[{"productId":"b0000000-…-000000000001","sku":"LAP-001","name":"Laptop 14 pulgadas","quantity":1,"unitPrice":"899.99","subtotal":"899.99"},
          {"productId":"b0000000-…-000000000002","sku":"MOU-001","name":"Mouse inalámbrico","quantity":2,"unitPrice":"19.90","subtotal":"39.80"}]}
```

Los importes se devuelven como **texto decimal** (`"939.79"`) para no perder precisión.

### 6.3 Listar órdenes (`GET /orders`, CLIENTE u OPERADOR)

```bash
curl -s "$G/orders?page=1&limit=5" -H "Authorization: Bearer $ANA"
```

`200` → `{"items":[…solo órdenes de Ana…],"total":3,"page":1,"limit":5}`. Con `$OPE` se ven las órdenes de todos los clientes. `limit` va de 1 a 50.

### 6.4 Consultar una orden (`GET /orders/:id`)

```bash
curl -s $G/orders/c0000000-0000-4000-8000-000000000001 -H "Authorization: Bearer $ANA"   # 200: es de Ana
curl -s $G/orders/c0000000-0000-4000-8000-000000000002 -H "Authorization: Bearer $ANA"   # 404: es de Luis
curl -s $G/orders/c0000000-0000-4000-8000-000000000002 -H "Authorization: Bearer $OPE"   # 200: OPERADOR
```

La orden ajena devuelve `{"statusCode":404,"message":"Orden no encontrada","requestId":"…"}`: no se confirma que exista y el intento queda auditado.

### 6.5 Aprobar o rechazar una orden (`PATCH /orders/:id/approve` y `/reject`, rol OPERADOR)

Toda orden nace `PENDIENTE`. Un OPERADOR la aprueba o la rechaza una sola vez. **Separación de funciones:** nadie revisa su propia orden, aunque tenga los roles CLIENTE y OPERADOR a la vez.

```bash
DUAL=$(curl -s -X POST $G/auth/login -H 'content-type: application/json' \
  -d '{"email":"dual@secureshop.test","password":"Cliente#2026Demo"}' | sed -E 's/.*"accessToken":"([^"]+)".*/\1/')
# El usuario dual compra como CLIENTE…
OID=$(curl -s -X POST $G/orders -H 'content-type: application/json' -H "Authorization: Bearer $DUAL" \
  -d '{"items":[{"productId":"b0000000-0000-4000-8000-000000000003","quantity":1}]}' | sed -E 's/^\{"id":"([^"]+)".*/\1/')
curl -s -X PATCH $G/orders/$OID/approve -H "Authorization: Bearer $DUAL"   # 403: es su propia orden
curl -s -X PATCH $G/orders/$OID/approve -H "Authorization: Bearer $OPE"    # 200: lo aprueba otro operador
curl -s -X PATCH $G/orders/$OID/reject  -H "Authorization: Bearer $OPE"    # 409: ya fue revisada
```

```
403 {"statusCode":403,"message":"Separación de funciones: no puede aprobar ni rechazar su propia orden","requestId":"…"}
200 {"id":"…","customerId":"a0000000-0000-4000-8000-000000000006","total":"45.50","status":"APROBADA",
     "reviewedBy":"a0000000-0000-4000-8000-000000000002","reviewedAt":"…","createdAt":"…","items":[…]}
409 {"statusCode":409,"message":"La orden ya fue revisada","requestId":"…"}
```

### 6.6 Solicitudes rechazadas

| Caso | Comando (resumido) | Respuesta esperada |
| --- | --- | --- |
| Sin token | `curl -X POST $G/orders -d '{…}'` | `401 {"message":"Token requerido"}` |
| Rol no autorizado (OPERADOR crea) | `… -H "Authorization: Bearer $OPE" -X POST $G/orders` | `403 {"message":"No tiene permisos para esta acción"}` |
| Datos inválidos y precio enviado por el cliente | `-d '{"items":[{"productId":"b0…01","quantity":-2,"unitPrice":"0.01"}]}'` | `400 {"message":["items.0.property unitPrice should not exist","items.0.quantity debe ser mayor o igual a 1"]}` |
| Producto inactivo o inexistente | `-d '{"items":[{"productId":"b0…05","quantity":1}]}'` | `422 {"message":"Producto inexistente o inactivo: b0…05"}` |
| Usuario desactivado con token vigente | (ver la prueba e2e `[E3]`) | `403 {"message":"Usuario no habilitado"}` |

---

## 7. Operaciones de Órdenes y comportamiento ante fallos

| Operación | Ruta | Roles | Regla de acceso |
| --- | --- | --- | --- |
| Crear orden | `POST /api/orders` | CLIENTE | La orden siempre queda a nombre del `sub` del JWT verificado. |
| Listar órdenes | `GET /api/orders?page&limit` | CLIENTE, OPERADOR | CLIENTE: solo las suyas. OPERADOR: todas (solo lectura). |
| Consultar orden | `GET /api/orders/:id` | CLIENTE, OPERADOR | CLIENTE: solo si es suya (si no, `404`). OPERADOR: cualquiera. |
| Aprobar orden | `PATCH /api/orders/:id/approve` | OPERADOR | Solo órdenes `PENDIENTE` de **otro** cliente (separación de funciones). |
| Rechazar orden | `PATCH /api/orders/:id/reject` | OPERADOR | Igual que aprobar. La revisión es definitiva. |

En **cada** solicitud protegida, Órdenes verifica el JWT y consulta al MS Usuarios si el solicitante sigue activo y qué roles tiene **hoy** (Zero Trust).

| Situación | Respuesta | Estado de `orders_db` |
| --- | --- | --- |
| Campos faltantes, formato o límites inválidos, `quantity ≤ 0`, sin ítems, más de 20 ítems, campos no permitidos | `400` | Sin cambios |
| Sin token, token inválido o expirado | `401` | Sin cambios |
| Rol no autorizado, o usuario desactivado o inexistente en el MS Usuarios | `403` | Sin cambios |
| Orden ajena (CLIENTE) | `404` | Solo se agrega una fila `ORDER_ACCESS_DENIED` a la auditoría |
| Un usuario intenta aprobar o rechazar su propia orden | `403` | Solo se agrega una fila `REVIEW_SOD_DENIED` a la auditoría |
| La orden ya fue aprobada o rechazada | `409` | Sin cambios |
| Producto inexistente o inactivo en el MS Productos | `422` | Solo se agrega una fila `ORDER_REJECTED` a la auditoría |
| Usuarios o Productos responden con datos con forma inválida | `502` | Sin cambios |
| Usuarios o Productos caídos o lentos (más de 3 s) | `503` | Sin cambios (falla cerrado) |
| Cualquier fallo al escribir la orden o sus ítems | `500` genérico con `requestId` | Transacción revertida: sin registros parciales |

El **precio unitario** se copia en `order_items.unit_price` al crear la orden. Si después cambia en Productos, la orden conserva el precio aplicado (lo verifica una prueba e2e).

---

## 8. Roles de la aplicación (mínimo privilegio)

| Rol | Órdenes | Productos | Usuarios |
| --- | --- | --- | --- |
| CLIENTE | Crear las propias; ver solo las propias | Ver el catálogo | Ver su perfil (`/users/me`) |
| OPERADOR | Ver todas; aprobar o rechazar las de **otros** clientes | Ver el catálogo | Ver su perfil |
| ADMIN | **Sin acceso** | Crear y actualizar | Listar y consultar usuarios |

Un usuario puede tener varios roles (`user_roles`). Si tiene CLIENTE y OPERADOR, suma los permisos de ambos **excepto** revisar sus propias órdenes: es la amenaza [E5](docs/STRIDE.md#7-matriz-stride) (elevación de privilegios por combinación de roles, CWE-284).

## 9. Integridad en la base de datos (`db/orders/init/01-schema.sql`)

| Restricción | Dónde |
| --- | --- |
| Claves primarias | `orders.id`, `order_items.id`, `order_reviews.order_id` (una revisión por orden), `audit_logs.id` |
| Claves foráneas | `order_items.order_id` y `order_reviews.order_id REFERENCES orders(id)` |
| `NOT NULL` | Todos los campos de negocio |
| `CHECK` | `total > 0`, `quantity BETWEEN 1 AND 100`, `unit_price > 0 AND unit_price <= 100000`, `subtotal = unit_price * quantity`, formato del SKU, decisión `APROBADA` o `RECHAZADA`, acción de auditoría en lista cerrada |
| `UNIQUE` | `(order_id, product_id)`: un producto aparece una sola vez por orden |
| Trigger diferido (al hacer COMMIT) | La orden tiene al menos 1 ítem y `total = Σ subtotal` |
| Trigger de separación de funciones | `order_reviews.reviewed_by` nunca es el `customer_id` de la orden |
| Transacción | Orden, ítems y auditoría en una sola transacción (`apps/orders/src/order-persistence.ts`) |
| Permisos | `orders_app`: solo `SELECT, INSERT` (también en `order_reviews`). Sin `UPDATE`, `DELETE`, `TRUNCATE` ni DDL: una aprobación no se edita ni se borra |

## 10. Principios de seguridad

Están detallados en [`docs/STRIDE.md` §8](docs/STRIDE.md#8-principios-de-seguridad-aplicados):

- **Zero Trust:** cada servicio verifica el JWT; Órdenes comprueba el estado actual del usuario, la propiedad de cada orden y la forma de las respuestas de sus dependencias.
- **Mínimo privilegio:** roles mínimos; una cuenta de base de datos por servicio con solo `SELECT` e `INSERT` en Órdenes; una red por base; contenedores sin root.
- **Shift Left:** pruebas de seguridad e integridad escritas junto con el código y versionadas en el repositorio. Se ejecutan **antes de integrar cada cambio** con los comandos del [paso 5](#paso-5-ejecutar-las-pruebas) (unitarias y e2e en Docker) y con la colección de Postman (`postman/`).
- **Defensa en profundidad:** cada regla se aplica en la aplicación **y** en la base de datos o la red. La auditoría lleva identificador de correlación y no guarda contraseñas, tokens ni secretos.

## 11. Comandos útiles

```bash
docker compose logs -f orders                         # registros JSON con correlationId
docker compose exec orders-db psql -U postgres -d orders_db -c "SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 10"
docker compose up -d --build orders                   # reconstruir solo Órdenes
```

## 12. Si algo falla

| Síntoma | Causa | Solución |
| --- | --- | --- |
| `required variable … is missing a value: Falta .env` | No existe `.env` | `cp .env.example .env` |
| `port is already allocated` (8080) | El puerto está ocupado | Cambie `GATEWAY_PORT` en `.env` y use ese puerto en las URLs |
| Un servicio no llega a `healthy` y su log muestra `password authentication failed` | Cambió una contraseña en `.env` después de crear el volumen | `docker compose down -v` y repita desde el paso 3 |
| El login responde `401 Credenciales inválidas` con las credenciales de la tabla | No se ejecutaron los seeds | Paso 4 |
| `429 Demasiadas solicitudes` | Límite de frecuencia del gateway | Espere 1 minuto |
| `./scripts/seed.sh: Permission denied` | El archivo perdió el permiso de ejecución | `sh scripts/seed.sh` |
| `relation "order_reviews" does not exist` o `500` al aprobar | El volumen de `orders_db` se creó con una versión anterior del esquema (los scripts de `init/` solo corren con la base vacía) | `docker compose down -v` y repita desde el paso 3 |
