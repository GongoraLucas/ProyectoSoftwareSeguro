/**
 * Pruebas directas sobre orders_db con la cuenta de la aplicación (orders_app):
 * restricciones, reversión de transacciones y mínimo privilegio.
 */
import { randomUUID } from 'crypto';
import { Client } from 'pg';
import { DataSource } from 'typeorm';
import { AuditLog, Order, OrderItem, OrderReview } from '../apps/orders/src/entities';
import { persistOrder } from '../apps/orders/src/order-persistence';
import { dbState, ordersDb, SEED } from './helpers';

const { users: U, products: P, orders: O } = SEED;
let db: Client;
beforeAll(async () => { db = await ordersDb(); });
afterAll(async () => db?.end());

/** Ejecuta las sentencias en una transacción; devuelve el código SQLSTATE del error (o null si hizo COMMIT). */
async function runTx(statements: [string, unknown[]?][]): Promise<string | null> {
  try {
    await db.query('BEGIN');
    for (const [sql, params] of statements) await db.query(sql, params);
    await db.query('COMMIT');
    return null;
  } catch (e) {
    await db.query('ROLLBACK').catch(() => undefined);
    return (e as { code: string }).code;
  }
}

const insertOrder = (id: string, total: string): [string, unknown[]] => ['INSERT INTO orders (id, customer_id, total) VALUES ($1, $2, $3)', [id, U.ana.id, total]];
const insertItem = (orderId: string, productId: string, qty: number, unit: string, subtotal: string): [string, unknown[]] => [
  `INSERT INTO order_items (order_id, product_id, product_sku, product_name, quantity, unit_price, subtotal)
   VALUES ($1, $2, 'LAP-001', 'Laptop 14 pulgadas', $3, $4, $5)`, [orderId, productId, qty, unit, subtotal]];

describe('6. Restricciones aplicadas directamente en la base de datos (la BD no cambia)', () => {
  let before: Awaited<ReturnType<typeof dbState>>;
  beforeEach(async () => { before = await dbState(db); });
  afterEach(async () => { expect(await dbState(db)).toEqual(before); });

  it('[T2] CHECK: quantity = 0 -> 23514', async () => {
    const id = randomUUID();
    expect(await runTx([insertOrder(id, '10.00'), insertItem(id, P.laptop.id, 0, '10.00', '0.00')])).toBe('23514');
  });

  it('[T2] CHECK: subtotal distinto de unit_price x quantity -> 23514', async () => {
    const id = randomUUID();
    expect(await runTx([insertOrder(id, '1.00'), insertItem(id, P.laptop.id, 2, '899.99', '1.00')])).toBe('23514');
  });

  it('[T2] CHECK: total negativo -> 23514', async () => {
    expect(await runTx([insertOrder(randomUUID(), '-5.00')])).toBe('23514');
  });

  it('[T2] NOT NULL: orden sin customer_id -> 23502', async () => {
    expect(await runTx([['INSERT INTO orders (id, customer_id, total) VALUES ($1, NULL, 10)', [randomUUID()]]])).toBe('23502');
  });

  it('[T3] UNIQUE: el mismo producto dos veces en una orden -> 23505', async () => {
    const id = randomUUID();
    expect(await runTx([
      insertOrder(id, '1799.98'),
      insertItem(id, P.laptop.id, 1, '899.99', '899.99'),
      insertItem(id, P.laptop.id, 1, '899.99', '899.99'),
    ])).toBe('23505');
  });

  it('[T3] FOREIGN KEY: ítem de una orden inexistente -> 23503', async () => {
    expect(await runTx([insertItem(randomUUID(), P.laptop.id, 1, '899.99', '899.99')])).toBe('23503');
  });

  it('[T3] trigger diferido: orden sin ítems no se puede confirmar -> 23514 al COMMIT', async () => {
    expect(await runTx([insertOrder(randomUUID(), '10.00')])).toBe('23514');
  });

  it('[T3] trigger diferido: total distinto de la suma de subtotales -> 23514 al COMMIT', async () => {
    const id = randomUUID();
    expect(await runTx([insertOrder(id, '0.01'), insertItem(id, P.laptop.id, 1, '899.99', '899.99')])).toBe('23514');
  });

  const insertReview = (orderId: string, reviewer: string, decision = 'APROBADA'): [string, unknown[]] =>
    ['INSERT INTO order_reviews (order_id, decision, reviewed_by) VALUES ($1, $2, $3)', [orderId, decision, reviewer]];

  it('[E5] trigger de separación de funciones: el cliente dueño no puede revisar su propia orden -> 23514', async () => {
    expect(await runTx([insertReview(O.luis1, U.luis.id)])).toBe('23514');
  });

  it('[E5] PRIMARY KEY: una orden no se puede revisar dos veces -> 23505', async () => {
    expect(await runTx([insertReview(O.luis1, U.operador.id), insertReview(O.luis1, U.dual.id, 'RECHAZADA')])).toBe('23505');
  });

  it('[E5] CHECK: decisión fuera de la lista (APROBADA, RECHAZADA) -> 23514', async () => {
    expect(await runTx([insertReview(O.luis1, U.operador.id, 'PENDIENTE')])).toBe('23514');
  });
});

describe('7. Reversión de la transacción ante un fallo', () => {
  it('[T3] si falla el segundo ítem, persistOrder (código real del MS Órdenes) revierte orden, ítems y auditoría', async () => {
    const ds = new DataSource({
      type: 'postgres', host: process.env.ORDERS_DB_HOST ?? 'orders-db', port: 5432, database: 'orders_db',
      username: 'orders_app', password: process.env.ORDERS_DB_APP_PASSWORD, entities: [Order, OrderItem, OrderReview, AuditLog],
    });
    await ds.initialize();
    const before = await dbState(db);
    const cid = `rollback-${randomUUID()}`;
    const line = { productId: P.laptop.id, productSku: 'LAP-001', productName: 'Laptop 14 pulgadas', quantity: 1, unitPrice: '899.99', subtotal: '899.99' };
    try {
      // La orden y el primer ítem se insertan; el segundo viola UNIQUE (order_id, product_id) -> fallo a mitad.
      await expect(persistOrder(ds, { customerId: U.ana.id, total: '1799.98', lines: [line, line] }, { correlationId: cid, actorId: U.ana.id, ip: null }))
        .rejects.toMatchObject({ code: '23505' });
    } finally {
      await ds.destroy();
    }
    expect(await dbState(db)).toEqual(before);
    expect((await db.query('SELECT count(*)::int AS n FROM audit_logs WHERE correlation_id = $1', [cid])).rows[0].n).toBe(0);
  });

  it('[T3] control: la misma operación sin fallo sí confirma orden, ítems y auditoría', async () => {
    const ds = new DataSource({
      type: 'postgres', host: process.env.ORDERS_DB_HOST ?? 'orders-db', port: 5432, database: 'orders_db',
      username: 'orders_app', password: process.env.ORDERS_DB_APP_PASSWORD, entities: [Order, OrderItem, OrderReview, AuditLog],
    });
    await ds.initialize();
    const before = await dbState(db);
    const line = { productId: P.monitor.id, productSku: 'MON-001', productName: 'Monitor 24 pulgadas', quantity: 2, unitPrice: '179.00', subtotal: '358.00' };
    try {
      await persistOrder(ds, { customerId: U.luis.id, total: '358.00', lines: [line] }, { correlationId: `commit-${randomUUID()}`, actorId: U.luis.id, ip: null });
    } finally {
      await ds.destroy();
    }
    expect(await dbState(db)).toEqual({ ...before, orders: before.orders + 1, items: before.items + 1, audit: before.audit + 1 });
  });
});

describe('8. Mínimo privilegio de la cuenta orders_app', () => {
  it.each([
    ['[R2] borrar la auditoría', 'DELETE FROM audit_logs'],
    ['[R2] modificar la auditoría', "UPDATE audit_logs SET action = 'ORDER_CREATED'"],
    ['[E4] modificar el total de una orden', 'UPDATE orders SET total = 0.01'],
    ['[E4] borrar ítems', 'DELETE FROM order_items'],
    ['[E4] vaciar órdenes', 'TRUNCATE orders CASCADE'],
    ['[E4] eliminar una tabla', 'DROP TABLE audit_logs'],
    ['[E4] crear tablas', 'CREATE TABLE x (id int)'],
    ['[E4] desactivar triggers de integridad', 'ALTER TABLE orders DISABLE TRIGGER ALL'],
    ['[E5] cambiar la decisión de una revisión', "UPDATE order_reviews SET decision = 'APROBADA'"],
    ['[E5] borrar revisiones', 'DELETE FROM order_reviews'],
    ['[E5] desactivar el trigger de separación de funciones', 'ALTER TABLE order_reviews DISABLE TRIGGER trg_order_reviews_sod'],
  ])('%s -> permiso denegado', async (_name, sql) => {
    const before = await dbState(db);
    const code = await runTx([[sql]]);
    expect(['42501']).toContain(code); // 42501 = insufficient_privilege (DROP/ALTER: must be owner)
    expect(await dbState(db)).toEqual(before);
  });
});
