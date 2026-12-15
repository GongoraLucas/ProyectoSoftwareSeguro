-- Seed MS Usuarios: roles y usuarios de prueba. Idempotente (se puede ejecutar varias veces).
-- Contraseñas SOLO de demostración (hash bcrypt, coste 12):
--   admin@secureshop.test     Admin#2026Demo     ADMIN
--   operador@secureshop.test  Operador#2026Demo  OPERADOR
--   ana@secureshop.test       Cliente#2026Demo   CLIENTE
--   luis@secureshop.test      Cliente#2026Demo   CLIENTE
--   inactivo@secureshop.test  Cliente#2026Demo   CLIENTE (desactivado)
--   dual@secureshop.test      Cliente#2026Demo   CLIENTE + OPERADOR (prueba de separación de funciones [E5])
BEGIN;
INSERT INTO roles (code, description) VALUES
  ('ADMIN',    'Administra usuarios y el catálogo de productos'),
  ('OPERADOR', 'Consulta todas las órdenes y aprueba o rechaza las de otros'),
  ('CLIENTE',  'Crea y consulta sus propias órdenes')
ON CONFLICT (code) DO NOTHING;

INSERT INTO users (id, email, full_name, password_hash, active) VALUES
  ('a0000000-0000-4000-8000-000000000001', 'admin@secureshop.test',    'Administrador Demo', '$2b$12$jqIInVwUKObgYGlVezqCe.E7Z..aCX7FW.3WIfJH5x3pY7COWy7li', true),
  ('a0000000-0000-4000-8000-000000000002', 'operador@secureshop.test', 'Operador Demo',      '$2b$12$OwxkGGeU6vvMOEgC4.AHquGjaCmcI7vudmQ4Qh.ibhHV47.xXYiMe', true),
  ('a0000000-0000-4000-8000-000000000003', 'ana@secureshop.test',      'Ana Cliente',        '$2b$12$8xgeUi5yg6H2/iTFnvzDxOW6iok1lOl8/JLvW/1SOqRo968RkHxhu', true),
  ('a0000000-0000-4000-8000-000000000004', 'luis@secureshop.test',     'Luis Cliente',       '$2b$12$8xgeUi5yg6H2/iTFnvzDxOW6iok1lOl8/JLvW/1SOqRo968RkHxhu', true),
  ('a0000000-0000-4000-8000-000000000005', 'inactivo@secureshop.test', 'Cliente Inactivo',   '$2b$12$8xgeUi5yg6H2/iTFnvzDxOW6iok1lOl8/JLvW/1SOqRo968RkHxhu', false),
  ('a0000000-0000-4000-8000-000000000006', 'dual@secureshop.test',     'Cliente y Operador', '$2b$12$8xgeUi5yg6H2/iTFnvzDxOW6iok1lOl8/JLvW/1SOqRo968RkHxhu', true)
ON CONFLICT (id) DO NOTHING;

INSERT INTO user_roles (user_id, role_code) VALUES
  ('a0000000-0000-4000-8000-000000000001', 'ADMIN'),
  ('a0000000-0000-4000-8000-000000000002', 'OPERADOR'),
  ('a0000000-0000-4000-8000-000000000003', 'CLIENTE'),
  ('a0000000-0000-4000-8000-000000000004', 'CLIENTE'),
  ('a0000000-0000-4000-8000-000000000005', 'CLIENTE'),
  ('a0000000-0000-4000-8000-000000000006', 'CLIENTE'),
  ('a0000000-0000-4000-8000-000000000006', 'OPERADOR')
ON CONFLICT DO NOTHING;
COMMIT;

SELECT u.email, string_agg(r.role_code, ',') AS roles, u.active FROM users u JOIN user_roles r ON r.user_id = u.id GROUP BY u.email, u.active ORDER BY u.email;
