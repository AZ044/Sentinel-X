## Attack Plan -- Reconnaissance, path traversal, SSRF et évasion (bonus)

- Statut : validé par l'équipe le 2026-10-29
- Scénario exécutable : `attacks/scenario-04-recon-ssrf.sh`
- Runbook : `attacks/runbooks/runbook-04-recon-ssrf.md`

### Rules of engagement

Attacks are limited to the local dockerized instance.
No third-party targets, no network scanning outside scope.
Contraintes spécifiques :

- Cibles : `GET /kb/view`, `POST /admin/fetch`, `GET /dashboard`.
- La partie SSRF reste interne à la pile Docker (Prometheus, l'app elle-même,
  l'adresse de métadonnées cloud `169.254.169.254` qui ne répond pas ici mais
  représente une cible classique).
- `POST /admin/fetch` exige un compte `admin` de laboratoire.

### Scope

- `GET /kb/view?doc=` (path traversal)
- `POST /admin/fetch` (SSRF)
- `GET /dashboard` (support de l'évasion par rotation d'IP)

### Attack vectors

- Path traversal encodé (`..%2f`, `%2e%2e`, double encodage).
- SSRF vers des adresses internes (`127.0.0.1`, `localhost`, `169.254.x`).
- Évasion : rotation de l'en-tête `X-Forwarded-For` pour diluer `source_ip`
  tout en gardant le même `remote_addr`.

### Tools used

- `curl` (piloté par `scenario-04-recon-ssrf.sh`).

### Success criteria

The detection system must generate alerts within 1 minute of launch :

- **100400** (path traversal, severity >= 10),
- **100410** (SSRF interne, severity >= 12),
- **100520** (rotation de X-Forwarded-For, severity >= 8, 5 source_ip pour un
  même remote_addr en 60 s).

### Stop criteria

- Les trois alertes ci-dessus générées, ou
- tous les vecteurs du scénario envoyés, ou
- durée maximale de 3 minutes atteinte, ou
- impact hors périmètre détecté (sortie réseau vers une cible non interne).

### MITRE ATT&CK mapping

- Path traversal et SSRF : **T1190 -- Exploit Public-Facing Application**
  (règles 100400, 100410).
- Évasion par rotation d'IP : **T1070 -- Indicator Removal / Defense Evasion**
  (règle 100520, mapping local).
- Détection d'outil : **T1595 -- Active Scanning** (règle 100510).
