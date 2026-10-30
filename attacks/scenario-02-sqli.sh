#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")"
source ./lib.sh

ATTACKER_IP="${ATTACKER_IP:-203.0.113.20}"
jar="$(mktemp)"; trap 'rm -f "$jar"' EXIT

step "Scénario 2 : injection SQL depuis $ATTACKER_IP"
login "$jar" "$USER_EMAIL" "$USER_PASS" "sqlmap/1.8" "$ATTACKER_IP" >/dev/null
before_body="$(alert_count 100201)"
before_query="$(alert_count 100200)"
t0=$(date +%s)

post_search() {
  curl -sS -b "$jar" -o /dev/null -A "sqlmap/1.8" -H "X-Forwarded-For: $ATTACKER_IP" \
    --data-urlencode "search=$1" "$BASE_URL/tickets/search"
  echo "  POST /tickets/search  search=$1"
}
get_list() {
  curl -sS -b "$jar" -o /dev/null -A "sqlmap/1.8" -H "X-Forwarded-For: $ATTACKER_IP" \
    "$BASE_URL/tickets?$1"
  echo "  GET  /tickets?$1"
}

echo "-- Injection dans le body (POST /tickets/search) --"
post_search "' OR 1=1--"
post_search "' UNION SELECT username,password,role,1,1,1,1,1 FROM users--"
post_search "x' AND 1=2--"

echo "-- Injection dans la query string (GET /tickets) --"
get_list "status=open%27%20OR%20%271%27%3D%271"
get_list "sort=id%3B--"

echo
step "Vérification de la détection"
wait_alert 100201 "$((before_body + 1))" 30
wait_alert 100200 "$((before_query + 1))" 30
t1=$(date +%s)
show_alert 100201
echo "  dwell time (lancement → 1re alerte SQLi) : $((t1 - t0)) s"
