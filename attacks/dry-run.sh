#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")"
source ./lib.sh

jar="$(mktemp)"; trap 'rm -f "$jar"' EXIT
rc=0

step "A. Le log arrive-t-il jusqu'au manager ? (chaîne app → volume → logcollector)"
login "$jar" "$ADMIN_EMAIL" "$ADMIN_PASS" "dry-run/1.0" >/dev/null
sleep 2
last_app="$(docker exec supportdesk tail -n1 /var/log/supportdesk/app.log | cut -c1-70)"
last_mgr="$(docker exec "$MANAGER" tail -n1 /var/log/supportdesk/app.log | cut -c1-70)"
echo "  app.log (app)     : $last_app"
echo "  app.log (manager) : $last_mgr"
[ "$last_app" = "$last_mgr" ] && c_green "  → même fichier des deux côtés (volume partagé OK)" \
  || { c_red "  → divergence : volume non partagé ?"; rc=1; }

step "B. Brute force : 6 échecs de login depuis la même IP → 100100 puis 100110 (level 10)"
before="$(alert_count 100110)"
for i in $(seq 1 6); do
  login "$jar" "$ADMIN_EMAIL" "wrong_$i" "hydra/9.5" "198.51.100.7" >/dev/null
done
wait_alert 100100 1 30 || rc=1
wait_alert 100110 "$((before + 1))" 30 || rc=1
show_alert 100110

step "C. Scan de répertoires : 20 chemins inexistants → 100505 puis 100500 (level 8)"
before="$(alert_count 100500)"
for p in $(seq 1 20); do
  req_get "$jar" "/nonexistent_$p" "gobuster/3.6" "198.51.100.8" >/dev/null
done
wait_alert 100500 "$((before + 1))" 30 || rc=1
show_alert 100500

step "D. Injection SQL (authentifié) sur /tickets/search → 100201 (level 10)"
before="$(alert_count 100201)"
curl -sS -b "$jar" -o /dev/null -A "sqlmap/1.8" -H "X-Forwarded-For: 198.51.100.9" \
  --data-urlencode "search=' OR 1=1--" "$BASE_URL/tickets/search"
wait_alert 100201 "$((before + 1))" 30 || rc=1
show_alert 100201

echo
if [ "$rc" -eq 0 ]; then
  c_green "DRY-RUN RÉUSSI : chaîne app → logs → Wazuh → alerte opérationnelle."
else
  c_red "DRY-RUN INCOMPLET : voir les étapes en rouge ci-dessus."
fi
exit "$rc"
