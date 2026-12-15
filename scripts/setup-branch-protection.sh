#!/usr/bin/env bash
# Crea los Repository Rulesets que protegen dev, test y main (requiere gh autenticado con permisos de admin).
#   gh auth login
#   ./scripts/setup-branch-protection.sh [owner/repo]
# Variables opcionales: APPROVALS (aprobaciones requeridas, def. 0), CODE_OWNERS (true|false, def. false).
# Para el entorno de defensa con 2+ integrantes use:  APPROVALS=1 CODE_OWNERS=true ./scripts/setup-branch-protection.sh
#
# Reglas por rama protegida (dev, test, main):
#   - sin push directo: todo cambio entra por Pull Request (rule: pull_request)
#   - check obligatorio "Control DevSecOps" (resume rama, modelo, pruebas) con rama actualizada (strict)
#   - sin force-push (non_fast_forward) ni borrado (deletion)
#   - sin actores que puedan saltarse las reglas (bypass_actors vacío)
# El flujo feature/* -> dev -> test -> main lo valida el check "Validación de flujo de ramas" dentro del gate.
set -euo pipefail

REPO="${1:-$(gh repo view --json nameWithOwner -q .nameWithOwner)}"
APPROVALS="${APPROVALS:-0}"
CODE_OWNERS="${CODE_OWNERS:-false}"

ruleset() { # $1 = rama
  cat <<JSON
{
  "name": "protect-$1",
  "target": "branch",
  "enforcement": "active",
  "bypass_actors": [],
  "conditions": { "ref_name": { "include": ["refs/heads/$1"], "exclude": [] } },
  "rules": [
    { "type": "deletion" },
    { "type": "non_fast_forward" },
    { "type": "pull_request", "parameters": {
        "required_approving_review_count": ${APPROVALS},
        "dismiss_stale_reviews_on_push": true,
        "require_code_owner_review": ${CODE_OWNERS},
        "require_last_push_approval": false,
        "required_review_thread_resolution": false } },
    { "type": "required_status_checks", "parameters": {
        "strict_required_status_checks_policy": true,
        "required_status_checks": [ { "context": "Control DevSecOps" } ] } }
  ]
}
JSON
}

for branch in dev test main; do
  existing="$(gh api "repos/${REPO}/rulesets" --jq ".[] | select(.name==\"protect-${branch}\") | .id" || true)"
  if [ -n "${existing}" ]; then
    echo "Actualizando ruleset protect-${branch} (#${existing})"
    ruleset "$branch" | gh api -X PUT "repos/${REPO}/rulesets/${existing}" --input - >/dev/null
  else
    echo "Creando ruleset protect-${branch}"
    ruleset "$branch" | gh api -X POST "repos/${REPO}/rulesets" --input - >/dev/null
  fi
done

# Solo squash/merge por PR; borrar la rama feature tras integrar.
gh api -X PATCH "repos/${REPO}" -f delete_branch_on_merge=true >/dev/null
echo "Listo. Verifique en: https://github.com/${REPO}/settings/rules"
