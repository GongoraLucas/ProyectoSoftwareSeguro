-- ===================== users_db (MS Usuarios) =====================
-- El esquema lo crea el administrador (postgres); la cuenta users_app no tiene permisos DDL.
REVOKE ALL ON DATABASE users_db FROM PUBLIC;
GRANT CONNECT ON DATABASE users_db TO users_app;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO users_app;

CREATE TABLE roles (
  code        varchar(20)  PRIMARY KEY CHECK (code ~ '^[A-Z_]{3,20}$'),
  description varchar(100) NOT NULL
);

CREATE TABLE users (
  id              uuid         PRIMARY KEY DEFAULT gen_random_uuid(),
  email           varchar(120) NOT NULL UNIQUE CHECK (email = lower(email) AND email ~ '^[^@\s]+@[^@\s]+\.[^@\s]+$'),
  full_name       varchar(80)  NOT NULL CHECK (length(trim(full_name)) >= 2),
  password_hash   char(60)     NOT NULL CHECK (password_hash ~ '^\$2[aby]\$'),
  active          boolean      NOT NULL DEFAULT true,
  failed_attempts integer      NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
  locked_until    timestamptz,
  created_at      timestamptz  NOT NULL DEFAULT now()
);

CREATE TABLE user_roles (
  user_id   uuid        NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  role_code varchar(20) NOT NULL REFERENCES roles(code) ON DELETE RESTRICT,
  PRIMARY KEY (user_id, role_code)
);

-- Mínimo privilegio: sin DELETE ni TRUNCATE; roles es de solo lectura para la aplicación.
GRANT SELECT                 ON roles      TO users_app;
GRANT SELECT, INSERT, UPDATE ON users      TO users_app;
GRANT SELECT, INSERT         ON user_roles TO users_app;
