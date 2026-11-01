#!/usr/bin/env bash
# Importe le dashboard « SupportDesk -- Détection » (saved objects) dans le
# dashboard Wazuh. Idempotent : les objets existants sont écrasés.
#
# Usage : wazuh/dashboard/import.sh            (identifiants lus dans .env)
# Pour ré-exporter après modification dans l'interface :
#   wazuh/dashboard/import.sh --export
set -uo pipefail
cd "$(dirname "$0")/../.."

DASHBOARD_URL="${DASHBOARD_URL:-https://localhost}"
NDJSON="wazuh/dashboard/supportdesk-detection.ndjson"
env_get() { grep -E "^$1 *=" .env 2>/dev/null | head -n 1 | cut -d= -f2- | sed 's/^ *//; s/ *$//'; }
USER="${INDEXER_USERNAME:-$(env_get INDEXER_USERNAME)}"; USER="${USER:-admin}"
PASS="${INDEXER_PASSWORD:-$(env_get INDEXER_PASSWORD)}"; PASS="${PASS:-SecretPassword}"

api() { curl -sk -u "$USER:$PASS" -H 'osd-xsrf: true' "$@"; }

if [ "${1:-}" = "--export" ]; then
  api -X POST "$DASHBOARD_URL/api/saved_objects/_export" -H 'Content-Type: application/json' \
    -d '{"objects":[{"type":"dashboard","id":"supportdesk-detection"}],"includeReferencesDeep":true}' \
    | grep -v '"exportedCount"' | grep -v '"type":"index-pattern"' > "$NDJSON.tmp" \
    && mv "$NDJSON.tmp" "$NDJSON" && echo "Exporté dans $NDJSON"
  exit
fi

res="$(api -X POST "$DASHBOARD_URL/api/saved_objects/_import?overwrite=true" -F "file=@$NDJSON")"
if printf '%s' "$res" | grep -q '"success":true'; then
  echo "Dashboard importé : $DASHBOARD_URL/app/dashboards#/view/supportdesk-detection"
else
  echo "Échec de l'import : $res" >&2
  exit 1
fi
