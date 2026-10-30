#!/usr/bin/env bash
set -uo pipefail

BASE_URL="${BASE_URL:-http://localhost:3000}"
REQUESTS="${REQUESTS:-2000}"
CONCURRENCY="${CONCURRENCY:-50}"
TARGET="${TARGET:-$BASE_URL/login}"

command -v ab >/dev/null || { echo "ApacheBench (ab) requis : apt install apache2-utils" >&2; exit 2; }

echo "=== Test de performance ==="
echo "Cible : $TARGET | $REQUESTS requêtes, concurrence $CONCURRENCY"
echo

out="$(ab -n "$REQUESTS" -c "$CONCURRENCY" -s 30 "$TARGET" 2>&1)" || { echo "$out"; exit 1; }

echo "$out" | grep -E \
  "Complete requests|Failed requests|Non-2xx|Requests per second|Time per request|Transfer rate|  50%|  95%|  99%| 100%"

echo
echo "=== Latence vue par l'application (/metrics, histogramme) ==="
metrics="$(curl -sS "$BASE_URL/metrics")"
echo "$metrics" | grep -E "^supportdesk_http_request_duration_seconds_(count|sum)" | head
echo
echo "Requêtes en vol au moment de la lecture :"
echo "$metrics" | grep "^supportdesk_http_requests_in_flight"
echo
echo "Interprétation : 0 'Failed requests' et 0 'Non-2xx' = l'app sert la charge"
echo "sans erreur ; comparer 'Requests per second' et le p95 avant/pendant une"
echo "attaque pour objectiver l'impact (cf. docs/alert-qualification-report.md)."
