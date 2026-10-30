#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")"
source ./lib.sh

ATTACKER_IP="${ATTACKER_IP:-203.0.113.30}"
jar="$(mktemp)"; trap 'rm -f "$jar"' EXIT

step "Scénario 3 : IDOR + énumération d'export depuis $ATTACKER_IP (compte jdupont)"
login "$jar" "$USER_EMAIL" "$USER_PASS" "curl/8.5.0" "$ATTACKER_IP" >/dev/null
before_idor="$(alert_count 100300)"
before_enum="$(alert_count 100310)"
t0=$(date +%s)

echo "-- Énumération : export de 15 tickets consécutifs --"
for id in $(seq 1 15); do
  code="$(req_get "$jar" "/tickets/$id/export" "curl/8.5.0" "$ATTACKER_IP")"
  printf '  GET /tickets/%s/export -> %s\n' "$id" "$code"
done

echo
step "Vérification de la détection"
wait_alert 100300 "$((before_idor + 1))" 30
wait_alert 100310 "$((before_enum + 1))" 30
t1=$(date +%s)
show_alert 100310
echo "  dwell time (lancement → alerte énumération) : $((t1 - t0)) s"
