-- ===================== products_db (MS Productos) =====================
REVOKE ALL ON DATABASE products_db FROM PUBLIC;
GRANT CONNECT ON DATABASE products_db TO products_app;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO products_app;

CREATE TABLE products (
  id         uuid          PRIMARY KEY DEFAULT gen_random_uuid(),
  sku        varchar(20)   NOT NULL UNIQUE CHECK (sku ~ '^[A-Z0-9-]{3,20}$'),
  name       varchar(100)  NOT NULL CHECK (length(trim(name)) >= 2),
  price      numeric(10,2) NOT NULL CHECK (price > 0 AND price <= 100000),
  active     boolean       NOT NULL DEFAULT true,
  created_at timestamptz   NOT NULL DEFAULT now(),
  updated_at timestamptz   NOT NULL DEFAULT now()
);

-- Sin DELETE: un producto se desactiva (active=false) para no romper el historial de órdenes.
GRANT SELECT, INSERT, UPDATE ON products TO products_app;
