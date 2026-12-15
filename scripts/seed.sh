#!/bin/sh
# Ejecuta los seeds en el orden obligatorio: Usuarios -> Productos -> Órdenes.
# Las órdenes de ejemplo referencian usuarios y productos de los otros dos servicios.
# Se ejecutan con la cuenta administradora de cada base (no con la cuenta de la aplicación).
set -eu
cd "$(dirname "$0")/.."
for svc in users products orders; do
  echo "== Seed de ${svc} =="
  docker compose exec -T "${svc}-db" sh -c 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -f /seed/seed.sql'
done
echo "Seeds completados."
