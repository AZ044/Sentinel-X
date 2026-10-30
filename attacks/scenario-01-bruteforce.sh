#!/usr/bin/env bash

set -e

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
source "$DIR/lib.sh"

wait_app

TARGET_URL="$TARGET_BASE/login"
EMAIL="admin@supportdesk.local"
ATTEMPTS=6
ATTACKER_IP="${ATTACKER_IP:-203.0.113.10}"

echo "=========================================================="
echo "[*] Démarrage Scénario 01 : Brute Force sur $TARGET_URL"
echo "[*] Utilisateur ciblé : $EMAIL"
echo "[*] Nombre de tentatives : $ATTEMPTS (Seuil règle 100110 : 5 en 60s)"
echo "[*] IP attaquante (X-Forwarded-For) : $ATTACKER_IP"
echo "=========================================================="

before="$(alert_count 100110)"
t0=$(date +%s)

for i in $(seq 1 $ATTEMPTS); do
  PASS="bad_guess_${i}_$(date +%s)"
  echo "[+] Tentative $i/$ATTEMPTS avec mot de passe: $PASS"
  
  HTTP_STATUS=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$TARGET_URL" \
    -H "Content-Type: application/x-www-form-urlencoded" \
    -H "User-Agent: Mozilla/5.0 (Hydra-Simulated-Test/1.0)" \
    -H "X-Forwarded-For: $ATTACKER_IP" \
    --data-urlencode "email=$EMAIL" \
    --data-urlencode "password=$PASS")
    
  echo "    -> Statut HTTP reçu : $HTTP_STATUS (Attendu 302 vers /login?error=1)"
  sleep 0.4
done

echo ""
echo "[*] Tentatives terminées. Vérification de l'alerte de corrélation 100110..."
wait_alert 100110 "$((before + 1))" 30 || exit 1
show_alert 100110
echo "    -> dwell time (lancement → alerte 100110) : $(( $(date +%s) - t0 )) s"

echo "[+] Scénario 01 terminé."

