-- Seed MS Órdenes. Requiere haber ejecutado antes los seeds de Usuarios y Productos:
-- customer_id = usuarios de users_db; product_id, sku, nombre y precio = productos de products_db.
-- Idempotente: cada orden se inserta con sus ítems en la MISMA transacción (el trigger diferido
-- exige ítems y total = suma de subtotales al hacer COMMIT).
BEGIN;
INSERT INTO orders (id, customer_id, total, created_at) VALUES
  ('c0000000-0000-4000-8000-000000000001', 'a0000000-0000-4000-8000-000000000003', 939.79, now() - interval '2 days'),
  ('c0000000-0000-4000-8000-000000000002', 'a0000000-0000-4000-8000-000000000004', 224.50, now() - interval '1 day'),
  ('c0000000-0000-4000-8000-000000000003', 'a0000000-0000-4000-8000-000000000003',  59.70, now() - interval '3 hours')
ON CONFLICT (id) DO NOTHING;

INSERT INTO order_items (id, order_id, product_id, product_sku, product_name, quantity, unit_price, subtotal) VALUES
  -- Ana: 1 x Laptop (899.99) + 2 x Mouse (19.90) = 939.79
  ('d0000000-0000-4000-8000-000000000001', 'c0000000-0000-4000-8000-000000000001', 'b0000000-0000-4000-8000-000000000001', 'LAP-001', 'Laptop 14 pulgadas',  1, 899.99, 899.99),
  ('d0000000-0000-4000-8000-000000000002', 'c0000000-0000-4000-8000-000000000001', 'b0000000-0000-4000-8000-000000000002', 'MOU-001', 'Mouse inalámbrico',    2,  19.90,  39.80),
  -- Luis: 1 x Teclado (45.50) + 1 x Monitor (179.00) = 224.50
  ('d0000000-0000-4000-8000-000000000003', 'c0000000-0000-4000-8000-000000000002', 'b0000000-0000-4000-8000-000000000003', 'KEY-001', 'Teclado mecánico',     1,  45.50,  45.50),
  ('d0000000-0000-4000-8000-000000000004', 'c0000000-0000-4000-8000-000000000002', 'b0000000-0000-4000-8000-000000000004', 'MON-001', 'Monitor 24 pulgadas',  1, 179.00, 179.00),
  -- Ana: 3 x Mouse (19.90) = 59.70
  ('d0000000-0000-4000-8000-000000000005', 'c0000000-0000-4000-8000-000000000003', 'b0000000-0000-4000-8000-000000000002', 'MOU-001', 'Mouse inalámbrico',    3,  19.90,  59.70)
ON CONFLICT (id) DO NOTHING;

INSERT INTO audit_logs (correlation_id, actor_id, action, order_id, details)
SELECT 'seed-' || o.id, o.customer_id, 'ORDER_CREATED', o.id, jsonb_build_object('total', o.total::text, 'source', 'seed')
  FROM orders o
 WHERE o.id IN ('c0000000-0000-4000-8000-000000000001', 'c0000000-0000-4000-8000-000000000002', 'c0000000-0000-4000-8000-000000000003')
   AND NOT EXISTS (SELECT 1 FROM audit_logs a WHERE a.order_id = o.id AND a.action = 'ORDER_CREATED');
COMMIT;

SELECT o.id, o.customer_id, o.total, count(i.id) AS items FROM orders o JOIN order_items i ON i.order_id = o.id GROUP BY o.id ORDER BY o.created_at;
