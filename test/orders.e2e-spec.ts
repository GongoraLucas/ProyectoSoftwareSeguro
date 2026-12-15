/**
 * Pruebas e2e contra el sistema levantado con Docker Compose, a través del API Gateway.
 * Cada prueba lleva entre corchetes el ID de la amenaza de docs/STRIDE.md que verifica.
 * Tras cada operación rechazada se comprueba el estado final de orders_db (sin órdenes, ítems ni auditoría de creación nuevos).
 */
import { randomUUID } from 'crypto';
import { Client } from 'pg';
import { api, ApiResponse, call, dbState, login, ordersDb, SEED, signToken, USERS_DIRECT } from './helpers';

const { users: U, products: P, orders: O } = SEED;
let db: Client;
let ana: string, luis: string, operador: string, admin: string;

beforeAll(async () => {
  db = await ordersDb();
  ana = await login(U.ana.email, U.ana.password);
  luis = await login(U.luis.email, U.luis.password);
  operador = await login(U.operador.email, U.operador.password);
  admin = await login(U.admin.email, U.admin.password);
});
afterAll(async () => db?.end());

/** Ejecuta una operación que DEBE ser rechazada y verifica que la BD de Órdenes quedó igual. */
async function expectRejected(op: () => Promise<ApiResponse>, status: number) {
  const before = await dbState(db);
  const res = await op();
  expect(res.status).toBe(status);
  expect(await dbState(db)).toEqual(before);
  return res;
}

const validItems = [{ productId: P.laptop.id, quantity: 1 }, { productId: P.mouse.id, quantity: 2 }];

describe('1. Creación válida', () => {
  it('[T1] crea la orden con precios del MS Productos y total calculado en el servidor (201)', async () => {
    const before = await dbState(db);
    const res = await api('POST', '/orders', { token: ana, body: { items: validItems } });
    expect(res.status).toBe(201);
    expect(res.body.customerId).toBe(U.ana.id);
    expect(res.body.total).toBe('939.79');
    expect(res.body.items.map((i: any) => [i.unitPrice, i.subtotal])).toEqual(expect.arrayContaining([['899.99', '899.99'], ['19.90', '39.80']]));
    const row = await db.query('SELECT customer_id, total::text FROM orders WHERE id = $1', [res.body.id]);
    expect(row.rows[0]).toEqual({ customer_id: U.ana.id, total: '939.79' });
    expect(await dbState(db)).toEqual({ ...before, orders: before.orders + 1, items: before.items + 2, audit: before.audit + 1 });
  });

  it('[R1][R3] registra la auditoría con el actor del JWT y el identificador de correlación recibido', async () => {
    const cid = `e2e-${randomUUID()}`;
    const res = await api('POST', '/orders', { token: ana, body: { items: [{ productId: P.teclado.id, quantity: 1 }] }, headers: { 'x-request-id': cid } });
    expect(res.status).toBe(201);
    expect(res.headers.get('x-request-id')).toBe(cid);
    const audit = await db.query('SELECT actor_id, action, order_id, details FROM audit_logs WHERE correlation_id = $1', [cid]);
    expect(audit.rows).toEqual([{ actor_id: U.ana.id, action: 'ORDER_CREATED', order_id: res.body.id, details: { total: '45.50', items: 1 } }]);
    expect(JSON.stringify(audit.rows)).not.toMatch(/eyJ|password|token/i);
  });

  it('conserva el precio unitario aplicado aunque el producto cambie de precio después', async () => {
    const created = await api('POST', '/orders', { token: luis, body: { items: [{ productId: P.mouse.id, quantity: 1 }] } });
    expect(created.status).toBe(201);
    try {
      expect((await api('PATCH', `/products/${P.mouse.id}`, { token: admin, body: { price: '25.00' } })).status).toBe(200);
      const again = await api('GET', `/orders/${created.body.id}`, { token: luis });
      expect(again.body.items[0].unitPrice).toBe('19.90');
      expect(again.body.total).toBe('19.90');
    } finally {
      await api('PATCH', `/products/${P.mouse.id}`, { token: admin, body: { price: P.mouse.price } });
    }
  });

  it('[I1] el CLIENTE solo lista sus órdenes; el OPERADOR ve todas', async () => {
    const mine = await api('GET', '/orders?limit=50', { token: ana });
    expect(mine.status).toBe(200);
    expect(mine.body.items.length).toBeGreaterThan(0);
    expect(mine.body.items.every((o: any) => o.customerId === U.ana.id)).toBe(true);
    const all = await api('GET', `/orders/${O.luis1}`, { token: operador });
    expect(all.status).toBe(200);
    expect(all.body.total).toBe('224.50');
  });
});

describe('2. Rechazo por falta de autorización (la BD no cambia)', () => {
  const body = { items: [{ productId: P.laptop.id, quantity: 1 }] };

  it('[S1] sin token -> 401', async () => {
    const r = await expectRejected(() => api('POST', '/orders', { body }), 401);
    expect(r.body.message).toBe('Token requerido');
  });

  it('[S1] token firmado con otra clave -> 401', async () => {
    const forged = signToken({ sub: U.ana.id, email: U.ana.email, roles: ['CLIENTE'] }, { secret: 'clave-del-atacante-0123456789abcdefghij' });
    await expectRejected(() => api('POST', '/orders', { token: forged, body }), 401);
  });

  it('[S1] token con alg "none" -> 401', async () => {
    const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const none = `${b64({ alg: 'none', typ: 'JWT' })}.${b64({ sub: U.ana.id, roles: ['CLIENTE'], iss: 'secureshop-users', aud: 'secureshop-api' })}.`;
    await expectRejected(() => api('POST', '/orders', { token: none, body }), 401);
  });

  it('[S1] token expirado -> 401', async () => {
    const expired = signToken({ sub: U.ana.id, email: U.ana.email, roles: ['CLIENTE'] }, { expiresIn: -10 });
    await expectRejected(() => api('POST', '/orders', { token: expired, body }), 401);
  });

  it('[E1] OPERADOR no puede crear órdenes; ADMIN no accede a órdenes; CLIENTE no gestiona productos -> 403', async () => {
    await expectRejected(() => api('POST', '/orders', { token: operador, body }), 403);
    await expectRejected(() => api('GET', '/orders', { token: admin }), 403);
    const p = await api('POST', '/products', { token: ana, body: { sku: 'HACK-001', name: 'Hack', price: '0.01' } });
    expect(p.status).toBe(403);
  });

  it('[E3] token vigente de un usuario desactivado -> 403 (Órdenes consulta su estado actual)', async () => {
    const stale = signToken({ sub: U.inactivo.id, email: U.inactivo.email, roles: ['CLIENTE'] });
    const r = await expectRejected(() => api('POST', '/orders', { token: stale, body }), 403);
    expect(r.body.message).toBe('Usuario no habilitado');
  });

  it('[E3] un token que dice OPERADOR no sirve si el usuario hoy solo es CLIENTE (se aplican los roles actuales -> 404)', async () => {
    const elevated = signToken({ sub: U.ana.id, email: U.ana.email, roles: ['CLIENTE', 'OPERADOR'] });
    const r = await api('GET', `/orders/${O.luis1}`, { token: elevated });
    expect(r.status).toBe(404); // se aplican los roles actuales (CLIENTE): la orden ajena no existe para Ana
  });

  it('[I1] un CLIENTE no puede ver la orden de otro cliente -> 404 y queda auditado', async () => {
    const cid = `e2e-${randomUUID()}`;
    const r = await expectRejected(() => api('GET', `/orders/${O.luis1}`, { token: ana, headers: { 'x-request-id': cid } }), 404);
    expect(r.body.message).toBe('Orden no encontrada');
    const audit = await db.query('SELECT actor_id, order_id FROM audit_logs WHERE correlation_id = $1 AND action = $2', [cid, 'ORDER_ACCESS_DENIED']);
    expect(audit.rows).toEqual([{ actor_id: U.ana.id, order_id: O.luis1 }]);
  });

  it('[S2] las rutas internas no se publican en el gateway -> 404', async () => {
    expect((await api('GET', `/internal/users/${U.ana.id}`)).status).toBe(404);
    expect((await api('GET', `/internal/products/${P.laptop.id}`)).status).toBe(404);
  });

  it('[S2] llamar a Usuarios directamente desde la red interna sin token de servicio -> 401', async () => {
    expect((await call('GET', `${USERS_DIRECT}/internal/users/${U.ana.id}`)).status).toBe(401);
    expect((await call('GET', `${USERS_DIRECT}/internal/users/${U.ana.id}`, { headers: { 'x-internal-token': 'adivinado-0123456789abcdef0123456789' } })).status).toBe(401);
  });
});

describe('3. Rechazo por datos inválidos (la BD no cambia)', () => {
  const post = (body: unknown) => () => api('POST', '/orders', { token: ana, body });

  it.each([
    ['sin items', {}],
    ['items vacío', { items: [] }],
    ['quantity 0', { items: [{ productId: P.laptop.id, quantity: 0 }] }],
    ['quantity negativa', { items: [{ productId: P.laptop.id, quantity: -3 }] }],
    ['quantity decimal', { items: [{ productId: P.laptop.id, quantity: 1.5 }] }],
    ['quantity mayor al límite', { items: [{ productId: P.laptop.id, quantity: 101 }] }],
    ['quantity como texto', { items: [{ productId: P.laptop.id, quantity: '2' }] }],
    ['productId no UUID', { items: [{ productId: '1 OR 1=1', quantity: 1 }] }],
  ])('[T2] %s -> 400', async (_name, body) => {
    await expectRejected(post(body), 400);
  });

  it('[T1] enviar unitPrice, subtotal o total -> 400 (el precio no lo decide el cliente)', async () => {
    const r = await expectRejected(post({ items: [{ productId: P.laptop.id, quantity: 1, unitPrice: '0.01' }], total: '0.01' }), 400);
    expect(JSON.stringify(r.body.message)).toMatch(/should not exist/);
  });

  it('[E2] enviar customerId para crear la orden a nombre de otro -> 400', async () => {
    await expectRejected(post({ customerId: U.luis.id, items: [{ productId: P.laptop.id, quantity: 1 }] }), 400);
  });

  it('[E2] registrarse enviando roles -> 400', async () => {
    const r = await api('POST', '/auth/register', { body: { email: `x${Date.now()}@test.com`, fullName: 'Atacante', password: 'Segura#2026xx', roles: ['ADMIN'] } });
    expect(r.status).toBe(400);
  });

  it('producto repetido en la misma orden -> 400', async () => {
    await expectRejected(post({ items: [{ productId: P.laptop.id, quantity: 1 }, { productId: P.laptop.id, quantity: 2 }] }), 400);
  });

  it('producto inexistente -> 422 (validado con el MS Productos)', async () => {
    const r = await expectRejected(post({ items: [{ productId: randomUUID(), quantity: 1 }] }), 422);
    expect(r.body.message).toMatch(/inexistente o inactivo/);
  });

  it('producto inactivo -> 422', async () => {
    await expectRejected(post({ items: [{ productId: P.inactivo.id, quantity: 1 }] }), 422);
  });

  it('[D1] más de 20 ítems -> 400', async () => {
    const items = Array.from({ length: 21 }, () => ({ productId: randomUUID(), quantity: 1 }));
    await expectRejected(post({ items }), 400);
  });

  it('[D1] cuerpo mayor a 16 KB -> 413', async () => {
    const raw = JSON.stringify({ items: [{ productId: P.laptop.id, quantity: 1 }], relleno: 'x'.repeat(20_000) });
    await expectRejected(() => api('POST', '/orders', { token: ana, raw }), 413);
  });

  it('[I2] JSON malformado -> 400 genérico, sin stack ni eco del contenido', async () => {
    const r = await expectRejected(() => api('POST', '/orders', { token: ana, raw: '{"items": [SECRETO' }), 400);
    expect(r.body.message).toBe('JSON inválido');
    expect(r.text).not.toMatch(/SECRETO|at .*\.js|SyntaxError|stack/);
  });

  it('[I2] id con formato inválido -> 400 sin detalles internos', async () => {
    const r = await api('GET', "/orders/1'%20OR%20'1'='1", { token: ana });
    expect(r.status).toBe(400);
    expect(r.text).not.toMatch(/QueryFailedError|postgres|at .*\.js|stack/i);
  });
});

describe('4. [E5] Separación de funciones: usuario con los roles CLIENTE y OPERADOR', () => {
  let dual: string;
  let dualOrder: string, luisOrder: string;
  const items = [{ productId: P.teclado.id, quantity: 1 }];
  const reviewsOf = async (orderId: string) => (await db.query('SELECT decision, reviewed_by FROM order_reviews WHERE order_id = $1', [orderId])).rows;

  beforeAll(async () => {
    dual = await login(U.dual.email, U.dual.password);
    const a = await api('POST', '/orders', { token: dual, body: { items } }); // como CLIENTE compra para sí mismo
    const b = await api('POST', '/orders', { token: luis, body: { items } });
    expect([a.status, b.status]).toEqual([201, 201]);
    dualOrder = a.body.id;
    luisOrder = b.body.id;
    expect(a.body.status).toBe('PENDIENTE');
  });

  it('[E5] NO puede aprobar su propia orden -> 403, no se crea la revisión y el intento se audita', async () => {
    const cid = `e2e-${randomUUID()}`;
    const r = await expectRejected(() => api('PATCH', `/orders/${dualOrder}/approve`, { token: dual, headers: { 'x-request-id': cid } }), 403);
    expect(r.body.message).toMatch(/Separación de funciones/);
    expect(await reviewsOf(dualOrder)).toEqual([]);
    const audit = await db.query('SELECT actor_id, order_id FROM audit_logs WHERE correlation_id = $1 AND action = $2', [cid, 'REVIEW_SOD_DENIED']);
    expect(audit.rows).toEqual([{ actor_id: U.dual.id, order_id: dualOrder }]);
  });

  it('[E5] tampoco puede rechazar su propia orden -> 403', async () => {
    await expectRejected(() => api('PATCH', `/orders/${dualOrder}/reject`, { token: dual }), 403);
    expect(await reviewsOf(dualOrder)).toEqual([]);
  });

  it('[E5] otro OPERADOR sí puede aprobarla -> 200 APROBADA y queda registrado quién la aprobó', async () => {
    const r = await api('PATCH', `/orders/${dualOrder}/approve`, { token: operador });
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ id: dualOrder, status: 'APROBADA', reviewedBy: U.operador.id });
    expect(await reviewsOf(dualOrder)).toEqual([{ decision: 'APROBADA', reviewed_by: U.operador.id }]);
  });

  it('[E5] una orden ya revisada no se puede volver a revisar -> 409', async () => {
    const r = await expectRejected(() => api('PATCH', `/orders/${dualOrder}/reject`, { token: operador }), 409);
    expect(r.body.message).toBe('La orden ya fue revisada');
    expect(await reviewsOf(dualOrder)).toEqual([{ decision: 'APROBADA', reviewed_by: U.operador.id }]);
  });

  it('[E5] el usuario dual sí puede rechazar la orden de OTRO cliente -> 200 RECHAZADA', async () => {
    const r = await api('PATCH', `/orders/${luisOrder}/reject`, { token: dual });
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ status: 'RECHAZADA', reviewedBy: U.dual.id });
  });

  it('[E1][E5] CLIENTE y ADMIN no pueden aprobar órdenes -> 403', async () => {
    const pending = await api('POST', '/orders', { token: ana, body: { items } });
    expect(pending.status).toBe(201);
    await expectRejected(() => api('PATCH', `/orders/${pending.body.id}/approve`, { token: ana }), 403);
    await expectRejected(() => api('PATCH', `/orders/${pending.body.id}/approve`, { token: admin }), 403);
    expect(await reviewsOf(pending.body.id)).toEqual([]);
  });

  it('[E3][E5] un token que dice OPERADOR no sirve para aprobar si el usuario hoy solo es CLIENTE -> 403', async () => {
    const elevated = signToken({ sub: U.ana.id, email: U.ana.email, roles: ['CLIENTE', 'OPERADOR'] });
    await expectRejected(() => api('PATCH', `/orders/${O.luis1}/approve`, { token: elevated }), 403);
  });

  it('[E5] aprobar una orden inexistente -> 404; id no UUID -> 400', async () => {
    await expectRejected(() => api('PATCH', `/orders/${randomUUID()}/approve`, { token: operador }), 404);
    await expectRejected(() => api('PATCH', '/orders/no-es-uuid/approve', { token: operador }), 400);
  });
});

describe('5. Correlación y DoS', () => {
  it('[R3] un X-Request-Id con formato inválido se reemplaza por uno generado', async () => {
    const r = await api('GET', '/products?limit=1', { headers: { 'x-request-id': 'x'.repeat(200) } });
    const id = r.headers.get('x-request-id');
    expect(id).not.toBe('x'.repeat(200));
    expect(id).toMatch(/^[A-Za-z0-9-]{8,64}$/);
  });

  it('[D3] paginación excesiva (limit=100000) -> 400', async () => {
    expect((await api('GET', '/orders?limit=100000', { token: ana })).status).toBe(400);
  });

  it('[D3] ráfaga de solicitudes -> el gateway responde 429', async () => {
    const statuses = await Promise.all(Array.from({ length: 300 }, () => api('GET', '/products?limit=1').then((r) => r.status)));
    expect(statuses).toContain(429);
    await new Promise((ok) => setTimeout(ok, 3000));
  });

  it('[S3] fuerza bruta contra /auth/login -> el gateway responde 429', async () => {
    const statuses: number[] = [];
    for (let i = 0; i < 40; i++) statuses.push((await api('POST', '/auth/login', { body: { email: 'nadie@secureshop.test', password: 'x' } })).status);
    expect(statuses).toContain(401);
    expect(statuses).toContain(429);
  });
});
