## Attack Plan -- Scénario 01 : Brute Force Authentification

- Statut : validé par l'équipe le 2026-10-29
- Scénario exécutable : `attacks/scenario-01-bruteforce.sh`
- Runbook : `attacks/runbooks/runbook-01-bruteforce.md`

### Rules of engagement
Attacks are limited to the local dockerized instance (`http://localhost:3000`).
No third-party targets, no network scanning outside scope.
Débit modéré pour tester le seuil de corrélation temporelle sans causer de déni de service non maîtrisé sur le conteneur applicatif.

### Scope
- Endpoint : `POST /login`
- Port : 3000 (HTTP)
- Hôte cible : application SupportDesk dockerisée

### Attack vectors
- Authentication brute force (Credential Guessing / Credential Stuffing)
- Soumission séquentielle de couples identifiant / mot de passe erronés

### Tools used
- `curl` (automatisation via script bash `attacks/scenario-01-bruteforce.sh`)
- Alternative possible : `hydra` (avec User-Agent personnalisé ou standard)

### Success criteria
The detection system must generate an alert with severity >= 10 and rule ID 100110 within 1 minute of launch (seuil de détection : 5 échecs consécutifs en moins de 60 secondes depuis la même adresse `source_ip`).

### Stop criteria
- Alerte Wazuh `rule.id: 100110` générée et constatée dans `/var/ossec/logs/alerts/alerts.json`.
- Maximum de 10 requêtes d'authentification envoyées.
- Durée maximale de test atteinte (2 minutes).
- Indisponibilité inattendue du service SupportDesk.

### MITRE ATT&CK mapping
Targeted technique: T1110.001 -- Brute Force: Password Guessing (Sous-technique T1110)

