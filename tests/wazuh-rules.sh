#!/usr/bin/env bash
# Rejoue les échantillons de wazuh/tests/samples/ dans wazuh-logtest et vérifie
# que les règles attendues se déclenchent (CONTRACT.md 9.1 / 9.3).
#
# Chaque fichier d'échantillons contient :
#   # expect: <rule.id> ...   règles qui doivent toutes apparaître
#   # max-level: <n>          aucune alerte de niveau > n (trafic légitime)
# puis une ligne JSON par événement. Un fichier = une session logtest, donc les
# règles de corrélation (frequency/timeframe) sont évaluées sur le fichier entier.
#
# Usage : tests/wazuh-rules.sh [fichier ...]   (défaut : tous les échantillons)
set -uo pipefail
cd "$(dirname "$0")/.."

LOCATION="/var/log/supportdesk/app.log"
files=("$@")
[ ${#files[@]} -eq 0 ] && files=(wazuh/tests/samples/*.log)

pass_n=0; fail_n=0
pass() { printf '  PASS  %s\n' "$1"; pass_n=$((pass_n + 1)); }
ko()   { printf '  FAIL  %s\n' "$1"; fail_n=$((fail_n + 1)); }

echo "=== Règles Wazuh rejouées sur les échantillons ==="

for f in "${files[@]}"; do
  echo
  echo "-- $f --"
  expect="$(sed -n 's/^# expect: *//p' "$f")"
  max_level="$(sed -n 's/^# max-level: *//p' "$f")"

  out="$(grep -v '^#' "$f" | docker compose exec -T wazuh.manager \
    /var/ossec/bin/wazuh-logtest -l "$LOCATION" 2>&1)"

  # Couples "id level" des alertes produites (phase 3)
  fired="$(printf '%s\n' "$out" | awk -F"'" '
    /\*\*Phase 3/ { p3 = 1; next }
    p3 && /^\tid:/ { id = $2 }
    p3 && /^\tlevel:/ { print id, $2; p3 = 0 }')"

  printf '%s\n' "$fired" | awk 'NF && $2 > 0 { print $1 " (level " $2 ")" }' \
    | sort | uniq -c | sed 's/^/    /'

  for id in $expect; do
    if printf '%s\n' "$fired" | awk '{print $1}' | grep -qx "$id"; then
      pass "règle $id déclenchée"
    else
      ko "règle $id attendue, non déclenchée"
    fi
  done

  if [ -n "$max_level" ]; then
    over="$(printf '%s\n' "$fired" | awk -v m="$max_level" 'NF && $2 > m' | sort -u)"
    if [ -z "$over" ]; then
      pass "aucune alerte de niveau > $max_level"
    else
      ko "alertes de niveau > $max_level : $(echo $over)"
    fi
  fi
done

echo
echo "================ RÉSULTAT ================"
echo "Vérifications : $pass_n PASS / $fail_n FAIL"
echo "=========================================="
[ "$fail_n" -eq 0 ]
