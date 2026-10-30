#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")/.."

BASE_URL="${BASE_URL:-http://localhost:3000}"
SESSIONS="${SESSIONS:-20}"
ACTIONS="${ACTIONS:-10}"
DURATION="${DURATION:-0}"

USERS=(
  "jdupont@supportdesk.local:User_123:user"
  "mmartin@supportdesk.local:User_123:user"
  "kwhite@supportdesk.local:User_123:user"
  "admin@supportdesk.local:Admin_123:admin"
)
UAS=(
  "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/17.0"
)
KB_DOCS=(password-policy.html vpn-guide.html badge-access-procedure.html)
STATUS=(open in_progress resolved)
PRIORITY=(low medium high urgent)
SEARCHES=(vpn password mailbox printer access network badge laptop)

total=$((SESSIONS * ACTIONS))
delay=0
if [ "$DURATION" -gt 0 ] && [ "$total" -gt 0 ]; then
  delay="$(awk -v d="$DURATION" -v t="$total" 'BEGIN{printf "%.3f", d/t}')"
fi

echo "Trafic réaliste : $SESSIONS sessions × $ACTIONS actions = $total requêtes"
[ "$DURATION" -gt 0 ] && echo "Durée cible : ${DURATION}s (délai ~${delay}s/action)" || echo "Mode : au plus vite"
echo "Cible : $BASE_URL"
echo

pick() { local arr=("$@"); echo "${arr[RANDOM % ${#arr[@]}]}"; }
t0=$(date +%s)
req=0

for s in $(seq 1 "$SESSIONS"); do
  jar="$(mktemp)"
  IFS=: read -r email pass role <<< "${USERS[RANDOM % ${#USERS[@]}]}"
  ua="$(pick "${UAS[@]}")"
  g() { curl -sS -b "$jar" -c "$jar" -o /dev/null -A "$ua" "$@"; }

  g --data-urlencode "email=$email" --data-urlencode "password=$pass" "$BASE_URL/login"
  g "$BASE_URL/dashboard"

  for a in $(seq 1 "$ACTIONS"); do
    case $((RANDOM % 7)) in
      0) g "$BASE_URL/tickets" ;;
      1) g "$BASE_URL/tickets?status=$(pick "${STATUS[@]}")&priority=$(pick "${PRIORITY[@]}")" ;;
      2) g --data-urlencode "search=$(pick "${SEARCHES[@]}")" "$BASE_URL/tickets/search" ;;
      3) g "$BASE_URL/tickets/$(( (RANDOM % 15) + 1 ))" ;;
      4) g "$BASE_URL/kb" && g "$BASE_URL/kb/view?doc=$(pick "${KB_DOCS[@]}")" ;;
      5) g "$BASE_URL/profile" && g --data-urlencode "display_name=User $s" --data-urlencode "theme=light" "$BASE_URL/profile" ;;
      6) [ "$role" = admin ] && g "$BASE_URL/admin" || g "$BASE_URL/tickets?view=mine" ;;
    esac
    req=$((req + 1))
    [ "$DURATION" -gt 0 ] && sleep "$delay"
  done

  g "$BASE_URL/logout"
  rm -f "$jar"
  printf '\r  session %d/%d (%d actions émises)   ' "$s" "$SESSIONS" "$req"
done

t1=$(date +%s)
echo
echo "Terminé : $req actions en $((t1 - t0)) s."
echo "Les logs correspondants sont dans /var/log/supportdesk/app.log (event_type normaux,"
echo "aucun motif d'attaque). Mesurer les faux positifs avec tests/measure-fp.sh."
