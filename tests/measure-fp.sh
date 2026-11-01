#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")/.."

MANAGER="${MANAGER:-$(docker compose ps -q wazuh.manager)}"
ALERTS_FILE="/var/ossec/logs/alerts/alerts.json"
SESSIONS="${SESSIONS:-20}"; ACTIONS="${ACTIONS:-10}"; DURATION="${DURATION:-0}"

count_sd() {
  docker exec "$MANAGER" sh -c \
    "grep -oE '\"id\":\"100[0-9]{3}\"' $ALERTS_FILE 2>/dev/null | grep -v '\"100000\"' | wc -l" \
    | tr -dc '0-9'
}
detail_tail() {
  docker exec "$MANAGER" sh -c \
    "grep -oE '\"id\":\"100[0-9]{3}\"' $ALERTS_FILE 2>/dev/null | tail -n $1 | sort | uniq -c"
}

log_lines() {
  docker compose exec -T supportdesk sh -c "wc -l < /var/log/supportdesk/app.log" | tr -dc '0-9'
}

before="$(count_sd)"; before="${before:-0}"
lines_before="$(log_lines)"; lines_before="${lines_before:-0}"
echo "Alertes SupportDesk avant mesure : $before"
echo

SESSIONS="$SESSIONS" ACTIONS="$ACTIONS" DURATION="$DURATION" tests/traffic.sh
lines_after="$(log_lines)"; lines_after="${lines_after:-0}"
total=$((lines_after - lines_before))

echo
echo "Attente de la propagation des alertes (15 s)..."
sleep 15

after="$(count_sd)"; after="${after:-0}"
fp=$((after - before))
[ "$fp" -lt 0 ] && fp=0

echo
echo "================ RÉSULTAT ================"
echo "Requêtes légitimes émises      : $total (lignes ajoutées à app.log)"
echo "Alertes SupportDesk nouvelles  : $fp  (toutes = faux positifs, trafic bénin)"
if [ "$total" -gt 0 ]; then
  rate="$(awk -v fp="$fp" -v t="$total" 'BEGIN{printf "%.2f", (fp*100.0)/t}')"
  echo "Taux de faux positifs          : ${rate} %  ($fp / $total)"
fi
echo
echo "Répartition des dernières alertes SupportDesk (si > 0) :"
[ "$fp" -gt 0 ] && detail_tail "$fp" | sed 's/^/  /' || echo "  (aucune nouvelle alerte : 0 faux positif)"
echo "=========================================="
