## Attack Plan -- Injection SQL

- Statut : validé par l'équipe le 2026-10-29
- Scénario exécutable : `attacks/scenario-02-sqli.sh`
- Runbook : `attacks/runbooks/runbook-02-sqli.md`

### Rules of engagement

Attacks are limited to the local dockerized instance.
No third-party targets, no network scanning outside scope.
Contraintes spécifiques :

- Cibles uniques : `POST /tickets/search` et `GET /tickets`.
- Authentification préalable avec un compte `user` de laboratoire (`jdupont`).
- Les requêtes de l'app concatènent l'entrée dans le SQL
  (`supportdesk/routes/tickets.js`) : l'injection est réelle, pas simulée.

### Scope

- `POST /tickets/search` (paramètre `search`, dans le body)
- `GET /tickets` (paramètres `status`, `priority`, `sort`, dans la query string)

### Attack vectors

- Injection SQL booléenne (`' OR 1=1--`).
- Injection SQL par UNION pour exfiltrer `users` (username, password, role).
- Injection dans la query string sous forme encodée (`%27`, `%20`, `%3d`).

### Tools used

- `curl` (piloté par `scenario-02-sqli.sh`), `User-Agent` = `sqlmap/1.8`.

### Success criteria

The detection system must generate an alert with severity >= 10 and rule ID
**100201** (injection dans le body) within 1 minute of launch.
Attendu complémentaire : **100200** (injection dans la query string, level 10)
sur les requêtes `GET /tickets` encodées ; les motifs encodés (`%27`, `--`,
`UNION SELECT`, `OR 1=1`) sont reconnus par la règle.

### Stop criteria

- Alertes 100201 et 100200 générées, ou
- tous les payloads du scénario envoyés, ou
- durée maximale de 2 minutes atteinte, ou
- impact hors périmètre détecté.

### MITRE ATT&CK mapping

- Technique ciblée : **T1190 -- Exploit Public-Facing Application** (règles
  100200, 100201). Variante « injection cassant la requête » détectée par
  **100210** (erreur serveur sur `/tickets`).
