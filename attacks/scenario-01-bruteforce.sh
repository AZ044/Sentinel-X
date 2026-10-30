#!/usr/bin/env bash
# attacks/scenario-01-bruteforce.sh -- Exécution du scénario Brute Force Authentification

set -e

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
source "$DIR/lib.sh"

wait_app

TARGET_URL="$TARGET_BASE/login"
EMAIL="admin@supportdesk.local"
ATTEMPTS=6

echo "=========================================================="
echo "[*] Démarrage Scénario 01 : Brute Force sur $TARGET_URL"
echo "[*] Utilisateur ciblé : $EMAIL"
echo "[*] Nombre de tentatives : $ATTEMPTS (Seuil règle 100110 : 5 en 60s)"
echo "=========================================================="

for i in $(seq 1 $ATTEMPTS); do
  PASS="bad_guess_${i}_$(date +%s)"
  echo "[+] Tentative $i/$ATTEMPTS avec mot de passe: $PASS"
  
  HTTP_STATUS=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$TARGET_URL" \
    -H "Content-Type: application/x-www-form-urlencoded" \
    -H "User-Agent: Mozilla/5.0 (Hydra-Simulated-Test/1.0)" \
    --data-urlencode "email=$EMAIL" \
    --data-urlencode "password=$PASS")
    
  echo "    -> Statut HTTP reçu : $HTTP_STATUS (Attendu 302 vers /login?error=1)"
  sleep 0.4
done

echo ""
echo "[*] Tentatives terminées. Vérification de l'alerte de corrélation 100110..."
check_wazuh_alert "100110" 8 || true

echo "[+] Scénario 01 terminé."

