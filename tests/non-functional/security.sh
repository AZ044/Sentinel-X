#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")/../.."

BASE_URL="${BASE_URL:-http://localhost:3000}"
MANAGER="${MANAGER:-b-spe-322-nce-3-1-sentinelx-4-wazuh.manager-1}"
fail=0
pass() { printf '  PASS  %s\n' "$1"; }
ko()   { printf '  FAIL  %s\n' "$1"; fail=$((fail + 1)); }

echo "=== Test de sécurité (chaîne d'observabilité) ==="

count_in_log() {
  docker exec supportdesk sh -c "grep -c '$1' /var/log/supportdesk/app.log 2>/dev/null || true" \
    | tr -dc '0-9'
}

n="$(count_in_log '\"\\(cookie\\|authorization\\)\"')"; n="${n:-0}"
if [ "$n" -eq 0 ]; then
  pass "aucun en-tête Cookie/Authorization dans les logs"
else
  ko "$n ligne(s) de log contiennent un en-tête secret"
fi

probe="S3cr3tProbe_$RANDOM"
curl -sS -o /dev/null -A "security-test" \
  --data-urlencode "email=admin@supportdesk.local" \
  --data-urlencode "password=$probe" "$BASE_URL/login"
sleep 1
if docker exec supportdesk grep -q "$probe" /var/log/supportdesk/app.log 2>/dev/null; then
  ko "le mot de passe soumis apparaît en clair dans app.log"
else
  pass "mot de passe soumis absent des logs (masquage effectif)"
fi

metrics="$(curl -sS "$BASE_URL/metrics")"
if echo "$metrics" | grep -qiE 'password|session|cookie|authorization'; then
  ko "/metrics expose un terme sensible"
else
  pass "/metrics n'expose aucun terme sensible"
fi
if echo "$metrics" | grep -qE 'route="[^"]*/[0-9]+'; then
  ko "/metrics contient un ID réel dans un label route (cardinalité)"
else
  pass "labels route normalisés (pas d'ID réel)"
fi

n="$(count_in_log '\"endpoint\":\"/metrics\"')"; n="${n:-0}"
if [ "$n" -eq 0 ]; then
  pass "/metrics absent des logs"
else
  ko "/metrics est journalisé ($n ligne(s), devrait être exclu)"
fi

if curl -sk -o /dev/null -w '%{http_code}' https://localhost/ 2>/dev/null | grep -qE '^(200|302|401)$'; then
  pass "dashboard Wazuh accessible en HTTPS"
else
  ko "dashboard Wazuh injoignable en HTTPS"
fi

code="$(curl -sS -o /dev/null -w '%{http_code}' "$BASE_URL/tickets")"
if [ "$code" = "302" ] || [ "$code" = "401" ] || [ "$code" = "403" ]; then
  pass "endpoint protégé refuse l'accès anonyme (HTTP $code)"
else
  ko "endpoint protégé accessible sans authentification (HTTP $code)"
fi

echo
[ "$fail" -eq 0 ] && { echo "SÉCURITÉ : tous les contrôles PASS"; exit 0; }
echo "SÉCURITÉ : $fail contrôle(s) en échec"; exit 1
