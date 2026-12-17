#!/usr/bin/env bash
# OPCIONAL: une docs/01..08 en un solo informe DOCX o PDF con pandoc (vía Docker).
# Uso: ./scripts/export-docs.sh docx   |   ./scripts/export-docs.sh pdf
# Requiere haber ejecutado antes ./scripts/render-diagrams.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FMT="${1:-docx}"
OUT="docs/informe-backend-v1.$FMT"

cd "$ROOT"
DOCS=( docs/0[1-8]-*.md )

if [[ "$FMT" == "pdf" ]]; then
  IMAGE="pandoc/latex"
  EXTRA=( --pdf-engine=xelatex -V geometry:margin=2cm -V mainfont="DejaVu Sans" )
else
  IMAGE="pandoc/core"
  EXTRA=()
fi

docker run --rm -u "$(id -u):$(id -g)" -v "$ROOT":/data -w /data "$IMAGE" \
  "${DOCS[@]}" --resource-path=docs --toc -M title="Backend V1 · Salas de Chat Seguras" \
  "${EXTRA[@]}" -o "$OUT"

echo "Generado: $OUT"
