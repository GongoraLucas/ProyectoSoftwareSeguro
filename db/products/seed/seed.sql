-- Seed MS Productos. Idempotente. Los ids y precios son los que usan las órdenes de ejemplo.
BEGIN;
INSERT INTO products (id, sku, name, price, active) VALUES
  ('b0000000-0000-4000-8000-000000000001', 'LAP-001', 'Laptop 14 pulgadas',     899.99, true),
  ('b0000000-0000-4000-8000-000000000002', 'MOU-001', 'Mouse inalámbrico',       19.90, true),
  ('b0000000-0000-4000-8000-000000000003', 'KEY-001', 'Teclado mecánico',        45.50, true),
  ('b0000000-0000-4000-8000-000000000004', 'MON-001', 'Monitor 24 pulgadas',    179.00, true),
  ('b0000000-0000-4000-8000-000000000005', 'OLD-001', 'Producto descontinuado',  10.00, false)
ON CONFLICT (id) DO NOTHING;
COMMIT;

SELECT sku, name, price, active FROM products ORDER BY sku;
