# Runbook -- Scénario 01 : Brute Force Authentification

- **Scénario associé** : [Attack Plan 01](../attack-plan-01-bruteforce.md)
- **Cible** : `POST http://localhost:3000/login`
- **Règles Wazuh attendues** :
  - Règle unitaire : `100100` (level 5, `SupportDesk: authentication failed`)
  - Règle de corrélation : `100110` (level 10, `SupportDesk: authentication brute force detected`)

---

## 1. Prérequis

1. La pile Docker est démarrée et saine :
   ```bash
   docker compose ps
   ```
2. Le fichier de logs applicatif est accessible :
   ```bash
   docker exec supportdesk tail -n 5 /var/log/supportdesk/app.log
   ```
3. Le manager Wazuh surveille le fichier `/var/log/supportdesk/app.log`.

---

## 2. Commandes exécutées

L'attaque consiste à émettre une série de 6 requêtes d'authentification invalides sur une courte période (< 10 secondes), ciblant un même compte utilisateur.

### Exécution via script automatisé :
```bash
./attacks/scenario-01-bruteforce.sh
```

### Ou exécution manuelle via commandes `curl` :
```bash
TARGET_URL="http://localhost:3000/login"
EMAIL="admin@supportdesk.local"
PASSWORDS=("wrongpass1" "wrongpass2" "wrongpass3" "wrongpass4" "wrongpass5" "wrongpass6")

for pwd in "${PASSWORDS[@]}"; do
  echo "[*] Tentative de connexion avec le mot de passe : $pwd"
  curl -s -i -X POST "$TARGET_URL" \
    -H "Content-Type: application/x-www-form-urlencoded" \
    -H "User-Agent: Mozilla/5.0 (Security-Test/1.0)" \
    --data-urlencode "email=$EMAIL" \
    --data-urlencode "password=$pwd" | head -n 5
  sleep 0.5
done
```

---

## 3. Observations

### 3.1 Réponses HTTP
- Chaque requête POST reçoit une réponse `302 Found` avec redirection vers `/login?error=1`.
- Le code de redirection 302 est le comportement attendu de l'application SupportDesk en cas d'échec (identique au comportement de redirection vers `/dashboard` en cas de succès, conformément à la section 1.4 de `CONTRACT.md`).

### 3.2 Logs applicatifs générés (`/var/log/supportdesk/app.log`)
Chaque échec produit une ligne JSON structurée conforme au contrat technique :

```json
{"timestamp":"2026-10-30T10:15:02.120Z","level":"WARN","event_type":"auth_failure","request_id":"5f83b2a1-0e12-4f33-912a-7b3b9b4a1c22","source_ip":"::ffff:172.18.0.1","remote_addr":"::ffff:172.18.0.1","method":"POST","endpoint":"/login","status_code":302,"duration_ms":1.2,"message":"Authentication failed for user: admin@supportdesk.local","user":"admin@supportdesk.local","user_agent":"Mozilla/5.0 (Security-Test/1.0)","content_type":"application/x-www-form-urlencoded","host":"localhost:3000","body":"{\"email\":\"admin@supportdesk.local\",\"password\":\"***\"}"}
```

**Constats importants sur le log :**
- `event_type` vaut bien `auth_failure` avec un niveau `WARN`.
- Le mot de passe saisi est masqué par le middleware logger (`"password":"***"`), aucun secret ne fuite dans les journaux.
- `source_ip` et `remote_addr` identifient la source de l'attaque.

---

## 4. Alertes Wazuh générées

### 4.1 Vérification en direct sur le manager Wazuh
```bash
docker exec b-spe-322-nce-3-1-sentinelx-4-wazuh.manager-1 tail -n 20 /var/ossec/logs/alerts/alerts.json | grep -E "100100|100110"
```

### 4.2 Alerte unitaire (Échecs 1 à 4)
Chaque échec individuel déclenche la règle `100100` :
```json
{
  "timestamp": "2026-10-30T10:15:02.150+0000",
  "rule": {
    "level": 5,
    "description": "SupportDesk: authentication failed",
    "id": "100100",
    "mitre": {
      "id": ["T1110.001"],
      "tactic": ["Credential Access"],
      "technique": ["Password Guessing"]
    },
    "groups": ["supportdesk", "supportdesk_auth"]
  },
  "agent": {
    "id": "000",
    "name": "wazuh.manager"
  },
  "data": {
    "event_type": "auth_failure",
    "source_ip": "::ffff:172.18.0.1",
    "user": "admin@supportdesk.local",
    "endpoint": "/login",
    "method": "POST",
    "status_code": "302"
  },
  "location": "/var/log/supportdesk/app.log"
}
```

### 4.3 Alerte de corrélation (Dès le 5e échec en moins de 60 secondes)
La règle de corrélation `100110` se déclenche (`frequency="5"`, `timeframe="60"`, `<same_field>data.source_ip</same_field>`) :
```json
{
  "timestamp": "2026-10-30T10:15:04.850+0000",
  "rule": {
    "level": 10,
    "description": "SupportDesk: authentication brute force detected (5 failures in 60s)",
    "id": "100110",
    "frequency": 5,
    "mitre": {
      "id": ["T1110"],
      "tactic": ["Credential Access"],
      "technique": ["Brute Force"]
    },
    "groups": ["supportdesk", "supportdesk_auth"]
  },
  "agent": {
    "id": "000",
    "name": "wazuh.manager"
  },
  "data": {
    "event_type": "auth_failure",
    "source_ip": "::ffff:172.18.0.1",
    "user": "admin@supportdesk.local",
    "endpoint": "/login",
    "method": "POST"
  },
  "location": "/var/log/supportdesk/app.log"
}
```

---

## 5. Visualisation dans les outils de supervision

### 5.1 Tableau de bord Wazuh (Threat Hunting)
- **Filtre DQL** : `rule.id:100110` ou `data.event_type:auth_failure and rule.level >= 10`.
- **Observation** : L'événement apparaît en sévérité 10 (High), rattaché à la technique MITRE `T1110`. Le champ `data.source_ip` indique précisément l'IP attaquante.

### 5.2 Tableau de bord Grafana (Observabilité)
- **Métrique** : `rate(supportdesk_auth_attempts_total{result="failure"}[1m])`.
- **Panneau "Événements WARN / ERROR"** : pic immédiat du nombre d'événements `auth_failure`.
- **Panneau "Tentatives d'authentification"** : courbe rouge d'échecs dépassant celle des succès.

---

## 6. Critère de succès validé
L'alerte `100110` de sévérité 10 est levée en moins de 2 secondes après le 5e essai, validant entièrement la chaîne de détection du brute force.

