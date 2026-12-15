import Decimal from 'decimal.js';
import { RemoteProduct } from './clients';
import { OrderItemDto } from './dto';

export interface PricedLine {
  productId: string; productSku: string; productName: string; quantity: number; unitPrice: string; subtotal: string;
}

/**
 * [T1] Subtotales y total calculados EN EL SERVIDOR con aritmética decimal (decimal.js),
 * usando el precio que devolvió el MS Productos. El precio queda congelado en la orden.
 */
export function priceOrder(items: OrderItemDto[], products: Map<string, RemoteProduct>): { lines: PricedLine[]; total: string } {
  let total = new Decimal(0);
  const lines = items.map((it) => {
    const p = products.get(it.productId);
    if (!p) throw new Error(`producto ${it.productId} sin precio`);
    const unit = new Decimal(p.price);
    const subtotal = unit.times(it.quantity);
    total = total.plus(subtotal);
    return { productId: p.id, productSku: p.sku, productName: p.name, quantity: it.quantity, unitPrice: unit.toFixed(2), subtotal: subtotal.toFixed(2) };
  });
  return { lines, total: total.toFixed(2) };
}
