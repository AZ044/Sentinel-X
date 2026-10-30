#!/usr/bin/env bash
# attacks/lib.sh -- Fonctions d'aide partagées pour les attaques et tests

TARGET_BASE="${TARGET_BASE:-http://localhost:3000}"
WAZUH_MANAGER_CONTAINER="${WAZUH_MANAGER_CONTAINER:-$(docker ps --filter "name=wazuh.manager" --format "{{.Names}}" | head -n 1)}"

# Attendre que l'application réponde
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

# Connexion et récupération de cookie
login_user() {
  local email="$1"
  local password="$2"
  local cookie_jar="$3"

  curl -s -c "$cookie_jar" -X POST "$TARGET_BASE/login" \
    -H "Content-Type: application/x-www-form-urlencoded" \
    --data-urlencode "email=$email" \
    --data-urlencode "password=$password" > /dev/null
}

# Vérifier la présence d'une alerte dans Wazuh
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

