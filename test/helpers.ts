import { JwtService } from '@nestjs/jwt';
import { Client } from 'pg';

export const GATEWAY = process.env.GATEWAY_URL ?? 'http://localhost:8080';
export const API = `${GATEWAY}/api`;
export const USERS_DIRECT = process.env.USERS_DIRECT_URL ?? 'http://users:3001';

// Datos de los seeds (db/<servicio>/seed/seed.sql).
export const SEED = {
  users: {
    admin: { id: 'a0000000-0000-4000-8000-000000000001', email: 'admin@secureshop.test', password: 'Admin#2026Demo' },
    operador: { id: 'a0000000-0000-4000-8000-000000000002', email: 'operador@secureshop.test', password: 'Operador#2026Demo' },
    ana: { id: 'a0000000-0000-4000-8000-000000000003', email: 'ana@secureshop.test', password: 'Cliente#2026Demo' },
    luis: { id: 'a0000000-0000-4000-8000-000000000004', email: 'luis@secureshop.test', password: 'Cliente#2026Demo' },
    inactivo: { id: 'a0000000-0000-4000-8000-000000000005', email: 'inactivo@secureshop.test', password: 'Cliente#2026Demo' },
    dual: { id: 'a0000000-0000-4000-8000-000000000006', email: 'dual@secureshop.test', password: 'Cliente#2026Demo' }, // CLIENTE + OPERADOR
  },
  products: {
    laptop: { id: 'b0000000-0000-4000-8000-000000000001', price: '899.99' },
    mouse: { id: 'b0000000-0000-4000-8000-000000000002', price: '19.90' },
    teclado: { id: 'b0000000-0000-4000-8000-000000000003', price: '45.50' },
    monitor: { id: 'b0000000-0000-4000-8000-000000000004', price: '179.00' },
    inactivo: { id: 'b0000000-0000-4000-8000-000000000005', price: '10.00' },
  },
  orders: {
    ana1: 'c0000000-0000-4000-8000-000000000001',
    luis1: 'c0000000-0000-4000-8000-000000000002',
  },
};

export interface ApiResponse { status: number; body: any; text: string; headers: Headers }

export async function call(
  method: string, url: string,
  opts: { token?: string; body?: unknown; raw?: string; headers?: Record<string, string> } = {},
): Promise<ApiResponse> {
  const headers: Record<string, string> = { ...(opts.headers ?? {}) };
  if (opts.token) headers.authorization = `Bearer ${opts.token}`;
  if (opts.body !== undefined || opts.raw !== undefined) headers['content-type'] = 'application/json';
  const res = await fetch(url, { method, headers, body: opts.raw ?? (opts.body !== undefined ? JSON.stringify(opts.body) : undefined) });
  const text = await res.text();
  let body: any = null;
  try { body = JSON.parse(text); } catch { body = text; }
  return { status: res.status, body, text, headers: res.headers };
}

export const api = (method: string, path: string, opts?: Parameters<typeof call>[2]) => call(method, `${API}${path}`, opts);

/** Login real contra el MS Usuarios (reintenta si el gateway limita la frecuencia de /auth). */
export async function login(email: string, password: string): Promise<string> {
  for (let attempt = 0; attempt < 10; attempt++) {
    const r = await api('POST', '/auth/login', { body: { email, password } });
    if (r.status === 200) return r.body.accessToken;
    if (r.status !== 429) throw new Error(`login ${email} -> ${r.status} ${r.text}`);
    await new Promise((ok) => setTimeout(ok, 5000));
  }
  throw new Error('login: límite de frecuencia persistente');
}

/** Firma un JWT con el secreto real: simula un token legítimo emitido antes (p. ej. antes de desactivar al usuario). */
export function signToken(payload: object, opts: { secret?: string; expiresIn?: string | number } = {}) {
  return new JwtService().sign(payload, {
    secret: opts.secret ?? process.env.JWT_SECRET, algorithm: 'HS256',
    issuer: 'secureshop-users', audience: 'secureshop-api', expiresIn: (opts.expiresIn ?? '5m') as any,
  });
}

/** Cliente PostgreSQL con la MISMA cuenta de mínimo privilegio que usa el MS Órdenes. */
export async function ordersDb(): Promise<Client> {
  const c = new Client({
    host: process.env.ORDERS_DB_HOST ?? 'orders-db', port: 5432, database: 'orders_db',
    user: 'orders_app', password: process.env.ORDERS_DB_APP_PASSWORD,
  });
  await c.connect();
  return c;
}

export interface DbState { orders: number; items: number; audit: number; reviews: number }
export async function dbState(db: Client): Promise<DbState> {
  const r = await db.query(`SELECT (SELECT count(*) FROM orders)::int AS orders,
                                   (SELECT count(*) FROM order_items)::int AS items,
                                   (SELECT count(*) FROM audit_logs WHERE action = 'ORDER_CREATED')::int AS audit,
                                   (SELECT count(*) FROM order_reviews)::int AS reviews`);
  return r.rows[0];
}
