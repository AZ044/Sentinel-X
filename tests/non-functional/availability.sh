#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")/../.."

BASE_URL="${BASE_URL:-http://localhost:3000}"
fail=0
pass() { printf '  PASS  %s\n' "$1"; }
ko()   { printf '  FAIL  %s\n' "$1"; fail=$((fail + 1)); }

echo "=== Test de disponibilité ==="

echo "-- État des services --"
docker compose ps --format '  {{.Service}}\t{{.Status}}' 2>/dev/null || docker compose ps

echo "-- Sondes --"
for probe in \
  "app /metrics:$BASE_URL/metrics" \
  "app /login:$BASE_URL/login" \
  "prometheus:-http://localhost:9090/-/healthy" \
  "grafana:-http://localhost:3001/api/health"; do
  name="${probe%%:*}"; url="${probe#*:}"; url="${url#-}"
  code="$(curl -sS -o /dev/null -w '%{http_code}' "$url" 2>/dev/null || echo 000)"
  if [ "$code" = "200" ]; then pass "$name répond (HTTP 200)"; else ko "$name : HTTP $code"; fi
done
code="$(curl -sk -o /dev/null -w '%{http_code}' https://localhost/ 2>/dev/null || echo 000)"
if [ "$code" != "000" ]; then pass "wazuh.dashboard répond (HTTP $code)"; else ko "wazuh.dashboard injoignable"; fi

if [ "${1:-}" = "--restart" ]; then
  echo "-- Reprise après redémarrage de supportdesk --"
  docker compose restart supportdesk >/dev/null 2>&1
  t0=$(date +%s); up=0
  for i in $(seq 1 60); do
    if curl -sS -o /dev/null -w '%{http_code}' "$BASE_URL/metrics" 2>/dev/null | grep -q 200; then
      up=1; break
    fi
    sleep 1
  done
  t1=$(date +%s)
  if [ "$up" = 1 ]; then pass "supportdesk de nouveau disponible en $((t1 - t0)) s"
  else ko "supportdesk non rétabli après 60 s"; fi
fi

echo
[ "$fail" -eq 0 ] && { echo "DISPONIBILITÉ : tous les contrôles PASS"; exit 0; }
echo "DISPONIBILITÉ : $fail contrôle(s) en échec"; exit 1
