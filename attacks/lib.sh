
set -uo pipefail

LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

BASE_URL="${BASE_URL:-http://localhost:3000}"
TARGET_BASE="${TARGET_BASE:-$BASE_URL}"
WAZUH_MANAGER_CONTAINER="${WAZUH_MANAGER_CONTAINER:-$(docker ps --filter "name=wazuh.manager" --format "{{.Names}}" | head -n 1)}"
MANAGER="${MANAGER:-${WAZUH_MANAGER_CONTAINER:-$(docker compose -f "$LIB_DIR/../docker-compose.yml" ps -q wazuh.manager)}}"
ALERTS_FILE="/var/ossec/logs/alerts/alerts.json"

ADMIN_EMAIL="${ADMIN_EMAIL:-admin@supportdesk.local}"
ADMIN_PASS="${ADMIN_PASS:-Admin_123}"
USER_EMAIL="${USER_EMAIL:-jdupont@supportdesk.local}"
USER_PASS="${USER_PASS:-User_123}"

c_blue() { printf '\033[1;34m%s\033[0m\n' "$*"; }
c_green() { printf '\033[1;32m%s\033[0m\n' "$*"; }
c_red() { printf '\033[1;31m%s\033[0m\n' "$*"; }

step() { c_blue "### $*"; }

login() {
  local jar="$1" email="$2" pass="$3" ua="${4:-Mozilla/5.0}" xff="${5:-}"
  local hdr=()
  [ -n "$xff" ] && hdr+=(-H "X-Forwarded-For: $xff")
  curl -sS -c "$jar" -b "$jar" -o /dev/null \
    -A "$ua" "${hdr[@]}" \
    --data-urlencode "email=$email" \
    --data-urlencode "password=$pass" \
    "$BASE_URL/login"
}

req_get() {
  local jar="$1" path="$2" ua="${3:-Mozilla/5.0}" xff="${4:-}"
  local hdr=()
  [ -n "$xff" ] && hdr+=(-H "X-Forwarded-For: $xff")
  curl -sS -b "$jar" -o /dev/null -w '%{http_code}' \
    -A "$ua" "${hdr[@]}" "$BASE_URL$path"
}

alert_count() {
  local n
  n="$(docker exec "$MANAGER" sh -c \
    "grep -c '\"id\":\"$1\"' $ALERTS_FILE 2>/dev/null || true" | tr -dc '0-9')"
  echo "${n:-0}"
}

wait_alert() {
  local rule="$1" min="${2:-1}" timeout="${3:-30}" n=0 t
  for t in $(seq 0 "$timeout"); do
    n="$(alert_count "$rule")"
    if [ "$n" -ge "$min" ]; then
      c_green "  → règle $rule : $n alerte(s), seuil atteint en $t s"
      return 0
    fi
    sleep 1
  done
  c_red "  → règle $rule : $n alerte(s), attendu >= $min après $timeout s"
  return 1
}

show_alert() {
  docker exec "$MANAGER" sh -c \
    "grep '\"id\":\"$1\"' $ALERTS_FILE 2>/dev/null | tail -n 1" \
    | python3 "$LIB_DIR/show_alert.py"
}

wait_app() {
  local retries=15
  while [ $retries -gt 0 ]; do
    if curl -s -f "$TARGET_BASE/metrics" > /dev/null 2>&1; then
      return 0
    fi
    sleep 2
    retries=$((retries - 1))
  done
  echo "[-] Erreur : L'application $TARGET_BASE n'est pas accessible." >&2
  return 1
}

login_user() {
  local email="$1"
  local password="$2"
  local cookie_jar="$3"

  curl -s -c "$cookie_jar" -X POST "$TARGET_BASE/login" \
    -H "Content-Type: application/x-www-form-urlencoded" \
    --data-urlencode "email=$email" \
    --data-urlencode "password=$password" > /dev/null
}

check_wazuh_alert() {
  local rule_id="$1"
  local wait_seconds="${2:-10}"

  if [ -z "$WAZUH_MANAGER_CONTAINER" ]; then
    echo "[!] Conteneur wazuh.manager introuvable via docker ps, saut de la vérification locale directe."
    return 0
  fi

  echo "[*] Recherche de l'alerte rule.id $rule_id dans $WAZUH_MANAGER_CONTAINER..."
  for _ in $(seq 1 "$wait_seconds"); do
    if docker exec "$WAZUH_MANAGER_CONTAINER" grep -q "\"id\":\"$rule_id\"" /var/ossec/logs/alerts/alerts.json 2>/dev/null; then
      echo "[+] Alerte $rule_id trouvée dans alerts.json !"
      return 0
    fi
    sleep 1
  done

  echo "[-] Alerte $rule_id non détectée après ${wait_seconds}s." >&2
  return 1
}

