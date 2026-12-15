#!/bin/sh
# Se ejecuta UNA vez, cuando el volumen de la base está vacío (docker-entrypoint-initdb.d).
# Crea la cuenta con la que corre el microservicio: sin superusuario, sin DDL, sin crear bases ni roles.
set -eu
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v app_pass="$APP_DB_PASSWORD" <<'SQL'
CREATE ROLE products_app LOGIN PASSWORD :'app_pass' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
SQL
