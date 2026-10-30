## Attack Plan -- IDOR et énumération de tickets

- Statut : validé par l'équipe le 2026-10-29
- Scénario exécutable : `attacks/scenario-03-idor-enum.sh`
- Runbook : `attacks/runbooks/runbook-03-idor-enum.md`

### Rules of engagement

Attacks are limited to the local dockerized instance.
No third-party targets, no network scanning outside scope.
Contraintes spécifiques :

- Cible unique : `GET /tickets/:id/export`.
- Compte `user` de laboratoire (`jdupont`, user_id 2) qui n'est propriétaire que
  d'une partie des tickets.
- L'export ne vérifie pas la propriété (`supportdesk/routes/tickets.js`) : la
  vulnérabilité IDOR est réelle.

### Scope

- `GET /tickets/:id/export` pour `id` de 1 à 15.

### Attack vectors

- IDOR (Insecure Direct Object Reference) : accès à des ressources appartenant
  à d'autres utilisateurs.
- Énumération séquentielle d'identifiants de tickets.

### Tools used

- `curl` (piloté par `scenario-03-idor-enum.sh`), `User-Agent` = `curl/8.5.0`.

### Success criteria

The detection system must generate an alert with severity >= 10 and rule ID
**100310** (énumération : 10 tickets différents exportés en 60 s) within 1
minute of launch.
Attendu complémentaire : **100300** (level 7) sur chaque export d'un ticket dont
l'utilisateur n'est pas propriétaire (`is_owner=false`, `user_role=user`). Les
exports des tickets possédés par l'attaquant ne déclenchent pas 100300. Les
administrateurs sont exclus (`user_role`), car ils ont le droit d'exporter.

### Stop criteria

- Alerte 100310 générée, ou
- 15 exports effectués, ou
- durée maximale de 2 minutes atteinte, ou
- impact hors périmètre détecté.

### MITRE ATT&CK mapping

- Technique ciblée : **T1190 -- Exploit Public-Facing Application** (IDOR, règles
  100300 et 100310). Proche de **T1087 -- Account/Resource Discovery** pour la
  phase d'énumération.
