import { randomUUID } from 'crypto';
import { DataSource } from 'typeorm';
import { AuditLog, Order, OrderItem } from './entities';
import { PricedLine } from './pricing';

export interface NewOrder { customerId: string; total: string; lines: PricedLine[] }
export interface AuditContext { correlationId: string; actorId: string; ip: string | null }

/**
 * [T3] CWE-460. Orden + ítems + evento de auditoría en UNA sola transacción:
 * si cualquier INSERT falla (restricción, caída de la BD...), se revierte todo y no quedan registros parciales.
 * Además, un CONSTRAINT TRIGGER diferido en la BD comprueba al hacer COMMIT que la orden tenga
 * al menos un ítem y que total = suma de subtotales.
 */
export async function persistOrder(ds: DataSource, data: NewOrder, audit: AuditContext): Promise<string> {
  const orderId = randomUUID();
  await ds.transaction(async (em) => {
    await em.getRepository(Order).insert({ id: orderId, customerId: data.customerId, total: data.total });
    for (const line of data.lines) {
      await em.getRepository(OrderItem).insert({ id: randomUUID(), orderId, ...line });
    }
    await em.getRepository(AuditLog).insert({
      id: randomUUID(), correlationId: audit.correlationId, actorId: audit.actorId, action: 'ORDER_CREATED',
      orderId, ip: audit.ip, details: { total: data.total, items: data.lines.length } as any,
    });
  });
  return orderId;
}
