#!/usr/bin/env bash
set -uo pipefail

BASE_URL="${BASE_URL:-http://localhost:3000}"
MANAGER_APP="${APP_CONTAINER:-supportdesk}"
LOG_FILE="/var/log/supportdesk/app.log"

ADMIN_EMAIL="admin@supportdesk.local"; ADMIN_PASS="Admin_123"
USER_EMAIL="jdupont@supportdesk.local"; USER_PASS="User_123"

pass_n=0; fail_n=0
pass() { printf '  PASS  %s\n' "$1"; pass_n=$((pass_n + 1)); }
ko()   { printf '  FAIL  %s\n' "$1"; fail_n=$((fail_n + 1)); }

uj="$(mktemp)"; aj="$(mktemp)"
trap 'rm -f "$uj" "$aj"' EXIT

start_line="$(docker exec "$MANAGER_APP" sh -c "wc -l < $LOG_FILE" 2>/dev/null | tr -dc '0-9')"
start_line="${start_line:-0}"

http() {
  local jar="$1" method="$2" path="$3"; shift 3
  curl -sS -b "$jar" -c "$jar" -o /dev/null -w '%{http_code}' \
    -A "functional-test/1.0" -X "$method" "$@" "$BASE_URL$path"
}

echo "=== Test fonctionnel des endpoints critiques ==="
echo "Cible : $BASE_URL"
echo

echo "-- Codes HTTP --"
code="$(curl -sS -o /dev/null -w '%{http_code}' "$BASE_URL/tickets")"
[ "$code" = 302 ] && pass "accès anonyme à /tickets redirigé (302)" || ko "/tickets anonyme : $code (attendu 302)"

code="$(http "$uj" POST /login --data-urlencode "email=$USER_EMAIL" --data-urlencode "password=$USER_PASS")"
[ "$code" = 302 ] && pass "login valide (302)" || ko "login valide : $code (attendu 302)"

code="$(curl -sS -c "$(mktemp)" -o /dev/null -w '%{http_code}' \
  --data-urlencode "email=$USER_EMAIL" --data-urlencode "password=wrong" "$BASE_URL/login")"
[ "$code" = 302 ] && pass "login invalide (302 vers /login?error=1)" || ko "login invalide : $code"

for probe in "/dashboard:200" "/tickets:200" "/tickets/1:200" "/kb/:200" "/profile:200" "/metrics:200"; do
  p="${probe%%:*}"; want="${probe#*:}"
  code="$(http "$uj" GET "$p")"
  [ "$code" = "$want" ] && pass "GET $p ($code)" || ko "GET $p : $code (attendu $want)"
done

http "$aj" POST /login --data-urlencode "email=$ADMIN_EMAIL" --data-urlencode "password=$ADMIN_PASS" >/dev/null
code="$(http "$aj" GET /admin)"
[ "$code" = 200 ] && pass "GET /admin en admin (200)" || ko "GET /admin : $code"
code="$(http "$uj" GET /admin)"
[ "$code" = 403 ] && pass "GET /admin en user refusé (403)" || ko "GET /admin user : $code (attendu 403)"

http "$uj" POST /tickets/search --data-urlencode "search=vpn" >/dev/null
http "$uj" GET "/tickets/2/export" >/dev/null
http "$uj" POST /tickets/1/comment --data-urlencode "content=test fonctionnel" >/dev/null
http "$uj" GET "/kb/view?doc=vpn-guide.html" >/dev/null
http "$uj" POST /profile --data-urlencode "display_name=Jean" --data-urlencode "theme=light" >/dev/null
http "$aj" POST /admin/fetch --data-urlencode "url=http://example.com" >/dev/null
http "$uj" GET "/nonexistent_functional_$RANDOM" >/dev/null
http "$uj" GET /logout >/dev/null

sleep 2

echo
echo "-- Couverture des event_type (CONTRACT.md 1.2) --"
new_events="$(docker exec "$MANAGER_APP" sh -c "tail -n +$((start_line + 1)) $LOG_FILE" 2>/dev/null \
  | python3 -I -c 'import sys, json
seen=set()
for line in sys.stdin:
    line=line.strip()
    if not line: continue
    try: seen.add(json.loads(line).get("event_type"))
    except Exception: pass
print(" ".join(sorted(x for x in seen if x)))')"

expected=(auth_success auth_failure logout ticket_list ticket_search ticket_view \
  ticket_export ticket_comment kb_view profile_update admin_access admin_fetch \
  access_denied not_found http_request)

covered=0
for e in "${expected[@]}"; do
  if printf '%s\n' $new_events | grep -qx "$e"; then
    covered=$((covered + 1)); printf '  [x] %s\n' "$e"
  else
    printf '  [ ] %s (non produit par ce test)\n' "$e"
  fi
done
rate="$(awk -v c="$covered" -v t="${#expected[@]}" 'BEGIN{printf "%.0f", c*100.0/t}')"

echo
echo "-- Invariants --"
if docker exec "$MANAGER_APP" sh -c "tail -n +$((start_line + 1)) $LOG_FILE | grep -c '\"endpoint\":\"/metrics\"' || true" | grep -qx 0; then
  pass "/metrics non journalisé"
else
  ko "/metrics journalisé (devrait être exclu)"
fi

echo
echo "================ RÉSULTAT ================"
echo "Assertions HTTP : $pass_n PASS / $fail_n FAIL"
echo "Couverture event_type : $covered/${#expected[@]} (${rate} %)"
echo "=========================================="
[ "$fail_n" -eq 0 ] && exit 0 || exit 1
