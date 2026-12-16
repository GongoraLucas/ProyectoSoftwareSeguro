# 8. Guía de sustentación

Guion para que **cualquier integrante** pueda ejecutar la demostración y responder preguntas. Duración estimada: 12–15 minutos.

## 8.1 Antes de entrar (10 min antes)

```bash
docker compose up -d --build
docker compose ps                         # los 3 contenedores "healthy"
stego-service/.venv/bin/python scripts/make_samples.py            # si samples/ está vacío
```

Abrir: Postman con la colección y el entorno importados · Swagger de AUTH (`localhost:3000/api/docs`) y de STEGO (`localhost:8000/docs`) · una terminal en la raíz del repo.

## 8.2 Guion de la demostración

| Paso | Qué hacer | Qué decir (idea clave) | Esperado |
|---|---|---|---|
| 1 | Mostrar `docker compose ps` y los dos Swagger | "Son dos aplicaciones distintas, en dos lenguajes, con su propio contenedor y su propia API" | 2 APIs vivas |
| 2 | Postman → **00 Setup** | "El admin crea usuarios; las contraseñas se guardan con argon2id" | 201 / 409 |
| 3 | **T05** y mostrar GET /api/users | "ana tiene dos roles; ANALYST está en ana y beto: es la tabla user_roles" | N:M visible |
| 4 | **T06** | "La BD impide duplicar la asignación, no solo el código" | 409 |
| 5 | **T02** | "Login correcto da un JWT RS256 de 15 minutos; el incorrecto, un mensaje genérico" | 200 / 401 |
| 6 | Pegar el token en jwt.io (opcional) | "Solo contiene sub, iss, aud, jti, iat, exp: **no** contiene permisos" | — |
| 7 | **T03** | "STEGO verifica la firma con la clave pública; la privada nunca sale de AUTH" | 401 ×3 |
| 8 | **T04** | "carla es USER: está autenticada pero no autorizada" | 403 |
| 9 | **T09** | "La imagen limpia da p bajo; la de LSB, p cercano a 1 y va a cuarentena" | sin_indicios / sospechoso |
| 10 | **T10** | "Validamos tamaño, firma real y la integridad de la imagen antes de analizar" | 415 / 422 / 413 |
| 11 | **T11** | "beto no puede ver el análisis de ana; devolvemos 404 para no revelar que existe" | 404 |
| 12 | **T07** | "Con el **mismo** JWT, tras quitarle el rol, se le niega: la autorización se consulta en la BD cada vez" | 200 → 403 |
| 13 | `docker compose stop auth` + **T08** | "Sin decisión de AUTH, STEGO no procesa nada: deny by default" | 503 |
| 14 | `docker compose start auth` + T12 | "Los logs registran el jti, nunca el token completo ni contraseñas" | logs limpios |

## 8.3 Preguntas probables y respuestas

**¿Por qué dos lenguajes?** Para que la independencia sea real y por el ecosistema de Python para análisis numérico de imágenes; AUTH usa el stack trabajado en clase.

**Si el JWT es válido, ¿por qué consultar a AUTH?** Porque un JWT prueba identidad en el momento de emisión, no que los permisos sigan vigentes. Si se revoca un rol, el token no cambia; la BD sí.

**¿Por qué RS256 y no HS256?** Con HS256 STEGO necesitaría el mismo secreto con el que se firman los tokens y podría emitirlos. Con RS256 STEGO solo tiene la clave pública: puede verificar, no firmar.

**¿Qué pasa si roban el JWT?** Vale como máximo 15 minutos, se puede revocar por `jti` con logout, y aun así cada operación pasa por la autorización vigente.

**¿Cómo se protege el endpoint interno?** Con un token de servicio comparado en tiempo constante y una red Docker interna. Reconocemos que falta mTLS; está en la matriz como riesgo residual.

**¿Qué detecta exactamente el chi-cuadrado?** Que los pares de valores (2k, 2k+1) del histograma estén anormalmente igualados, lo que produce el reemplazo LSB con datos aleatorios. Es un indicio, no una prueba.

**¿Qué no detecta?** LSB matching (±1), incrustación dispersa con baja tasa, técnicas en JPEG/DCT y datos en metadatos.

**¿Por qué no se acepta JPEG?** Porque la compresión con pérdida destruye los LSB y el método no aplica.

**¿Por qué 404 y no 403 en resultados ajenos?** Para no confirmar que el análisis existe (evita enumeración de recursos).

**¿Dónde se ve ISO 27001 / 27034?** En la matriz de riesgos: cada control está mapeado a un control de referencia. No afirmamos certificación.

**¿Cómo aplicaron Shift Left?** Las pruebas de los componentes de seguridad se escribieron antes que el código (TDD) y cada commit corresponde a una tarea con sus tests en verde.

## 8.4 Si algo falla en vivo

| Síntoma | Causa probable | Solución rápida |
|---|---|---|
| 401 en todo | token caducado (15 min) | volver a ejecutar la carpeta T02 |
| Setup da 401 | `admin_password` del entorno ≠ `.env` | corregir la variable del entorno de Postman |
| T09/T10 "file not found" | muestras no generadas o newman sin `--working-dir .` | `stego-service/.venv/bin/python scripts/make_samples.py` |
| 503 inesperado | AUTH quedó detenido tras T08 | `docker compose start auth` |
| 429 en login | rate limit: más de 10 intentos por minuto desde la misma IP | esperar 60 s |
