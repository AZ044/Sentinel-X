# Sentinel X

Rendre observable et surveiller l'application web **SupportDesk** (gestionnaire de tickets interne) :

- **Observabilité** : logs JSON structurés et endpoint `/metrics` lus par Prometheus et affichés dans Grafana.
- **Détection** : Wazuh lit les logs de l'application et déclenche des règles personnalisées sur les attaques connues (brute force, injection SQL, IDOR, path traversal, SSRF, scan).

Toutes les décisions techniques communes (schéma des logs, ports, réseaux, variables, métriques, conventions Wazuh) sont dans **[CONTRACT.md](CONTRACT.md)**. En cas de doute, c'est lui qui fait foi.

## Architecture

```
                 ┌──────────────┐  scrape /metrics  ┌────────────┐      ┌─────────┐
  navigateur ──▶ │ supportdesk  │ ◀──────────────── │ prometheus │ ◀─── │ grafana │
   :3000         │  (Node.js)   │      app-net      └────────────┘      └─────────┘
                 └──────┬───────┘                    monitoring-net        :3001
                        │ app.log (volume app-logs, lecture seule côté Wazuh)
                        ▼
                 ┌───────────────┐    ┌───────────────┐    ┌─────────────────┐
                 │ wazuh.manager │ ─▶ │ wazuh.indexer │ ─▶ │ wazuh.dashboard │
                 │ règles 100xxx │    └───────────────┘    └─────────────────┘
                 └───────────────┘        wazuh-net          https://localhost
```

| service | URL | rôle |
|---|---|---|
| SupportDesk | http://localhost:3000 | application instrumentée |
| Métriques | http://localhost:3000/metrics | format texte Prometheus |
| Prometheus | http://localhost:9090 | collecte des métriques (toutes les 5 s) |
| Grafana | http://localhost:3001 | tableaux de bord |
| Wazuh dashboard | https://localhost | alertes de sécurité |
| Wazuh indexer / API | 9200 / 55000 | interne à la pile Wazuh |

## Prérequis

- Docker et Docker Compose v2
- 8 Go de RAM minimum (12 Go recommandés), 4 cœurs
- Paramètre noyau pour l'indexer Wazuh :

```bash
sudo sysctl -w vm.max_map_count=262144
```

Détails et réglage permanent : CONTRACT.md, section 4.1.

## Démarrage

```bash
# 1. Variables d'environnement (puis remplir les secrets)
cp .env.example .env

# 2. Certificats Wazuh, une seule fois (ils ne sont pas versionnés)
docker compose --profile certs run --rm wazuh-certs-generator

# 3. Toute la pile
docker compose up -d --build

# 4. Attendre que tout soit "healthy" (Wazuh met plusieurs minutes au premier démarrage)
docker compose ps

# 5. Importer le dashboard Wazuh « SupportDesk -- Détection » (une fois la pile prête)
wazuh/dashboard/import.sh
```

Pour repartir de zéro (logs, base Prometheus, données Wazuh) : `docker compose down -v`.

### Comptes de test de l'application

| utilisateur | e-mail | mot de passe | rôle |
|---|---|---|---|
| admin | admin@supportdesk.local | Admin_123 | admin |
| helpdesk | helpdesk@supportdesk.local | Help_123 | admin |
| jdupont | jdupont@supportdesk.local | User_123 | user |

Les autres comptes `user` sont dans `supportdesk/database/seed.js`. Ces identifiants sont volontairement faibles : l'application est une cible de laboratoire.

## Endpoints de l'application

| méthode | endpoint | `event_type` journalisé | faille visée |
|---|---|---|---|
| GET / POST | `/login` | `auth_success` / `auth_failure` | brute force |
| GET | `/logout` | `logout` | |
| GET | `/dashboard` | `http_request` | |
| GET | `/tickets?status=&priority=&sort=` | `ticket_list` | injection SQL |
| POST | `/tickets/search` | `ticket_search` | injection SQL |
| GET | `/tickets/:id` | `ticket_view` | |
| GET | `/tickets/:id/export` | `ticket_export` | IDOR |
| POST | `/tickets/:id/comment` | `ticket_comment` | |
| GET | `/kb`, `/kb/view?doc=` | `kb_view` | path traversal |
| GET / POST | `/profile` | `profile_update` | |
| GET | `/admin` | `admin_access` | élévation de privilèges |
| POST | `/admin/fetch` | `admin_fetch` | SSRF |
| GET | `/metrics` | non journalisé | |

Toute réponse 403, 404 ou 5xx est journalisée en `access_denied`, `not_found` ou `server_error`. Liste complète et règles de choix : CONTRACT.md, section 1.2.

## Logs

- Fichier : `/var/log/supportdesk/app.log` dans le conteneur, partagé avec `wazuh.manager` par le volume `app-logs`.
- Une ligne JSON plate par requête, schéma décrit dans CONTRACT.md 1.1 et dans [docs/log-schema.json](docs/log-schema.json).
- Les mots de passe sont masqués (`"***"`), les en-têtes `Cookie` et `Authorization` ne sont jamais écrits.

```bash
docker compose exec supportdesk tail -f /var/log/supportdesk/app.log
```

### Vérifier que les logs respectent le contrat

```bash
tests/check_log_contract.sh                     # lit app.log dans le conteneur
tests/check_log_contract.sh -f app.log          # ou un fichier local
tests/check_log_contract.sh --coverage          # exige chaque event_type au moins une fois
tests/check_log_contract.sh --metrics http://localhost:3000/metrics   # logs == métriques
```

Le script a besoin de `jq`. S'il n'est pas installé, il utilise l'image Docker `ghcr.io/jqlang/jq`. Il renvoie 0 si le log est conforme, 1 sinon, avec les lignes en cause.

## Métriques

Préfixe `supportdesk_`, plus les métriques par défaut `process_*` et `nodejs_*` :

| métrique | type | labels |
|---|---|---|
| `supportdesk_http_requests_total` | counter | `method`, `route`, `status_code` |
| `supportdesk_http_request_duration_seconds` | histogram | `method`, `route` |
| `supportdesk_http_requests_in_flight` | gauge | |
| `supportdesk_auth_attempts_total` | counter | `result` |
| `supportdesk_events_total` | counter | `event_type`, `level` |

`route` contient le modèle de route (`/tickets/:id/export`), jamais l'URL réelle, pour limiter la cardinalité. Détails : CONTRACT.md, section 6.

## Détection Wazuh

- Décodeur : `wazuh/decoders/0000-supportdesk_decoder.xml`
- Règles : `wazuh/rules/supportdesk_rules.xml`, IDs 100000 à 100999, une famille d'attaque par centaine (CONTRACT.md 7.1).
- Le manager lit `app.log` directement (`<localfile>` dans `wazuh/config/wazuh_cluster/wazuh_manager.conf`), sans agent.

Tester une ligne de log contre les règles :

```bash
docker compose exec -it wazuh.manager /var/ossec/bin/wazuh-logtest
# coller une ligne de app.log, vérifier le rule.id et le level en phase 3
```

Rejouer automatiquement les données d'entraînement (`wazuh/tests/samples/` :
authentification, attaques web, scan, énumération, erreurs, trafic normal) et
vérifier que chaque règle attendue se déclenche :

```bash
tests/wazuh-rules.sh        # 20/20 vérifications, les 20 règles de détection couvertes
```

Après une modification des règles ou du décodeur : `docker compose restart wazuh.manager`.

Vérification de bout en bout (application → manager → alerte) : CONTRACT.md, section 2.6.

## Attaques et validation de la détection

> Toutes les attaques ciblent **uniquement** l'instance locale dockerisée.

```bash
./attacks/dry-run.sh                      # valide la chaîne app → logs → Wazuh → alerte
./attacks/scenario-01-bruteforce.sh       # brute force       → 100110 (level 10)
./attacks/scenario-02-sqli.sh             # injection SQL     → 100200/100201 (level 10)
./attacks/scenario-03-idor-enum.sh        # IDOR + énumération → 100300/100310
./attacks/scenario-04-recon-ssrf.sh       # traversal/SSRF/évasion → 100400/100410/100520
```

Chaque scénario a un **Attack Plan** (`attacks/attack-plan-0X-*.md`) validé avant
exécution et un **runbook** (`attacks/runbooks/`) avec commandes, observations et
alertes. Index : `docs/runbook.md`. Les 21 règles couvrent brute force, SQLi,
IDOR, path traversal, SSRF, scan, détection d'outil et évasion par rotation d'IP.

## Tests

Suite de 4 tests (sujet : 1 fonctionnel + 3 non fonctionnels) :

| test | commande | résultat de référence |
|---|---|---|
| Fonctionnel (endpoints critiques) | `tests/functional/endpoints.sh` | 12/12 assertions, couverture event_type 15/15 |
| Performance | `tests/non-functional/performance.sh` | ~2000 req/s, 0 échec, p95 ≈ 17 ms |
| Sécurité | `tests/non-functional/security.sh` | tous PASS |
| Disponibilité | `tests/non-functional/availability.sh [--restart]` | tous PASS |

Outils associés (hors suite) :

| outil | commande | résultat de référence |
|---|---|---|
| Conformité des logs (section 9) | `tests/check_log_contract.sh --coverage` | vérifications 1-8 OK |
| Règles Wazuh sur données d'entraînement | `tests/wazuh-rules.sh` | 20/20 PASS |
| Trafic réaliste | `SESSIONS=30 ACTIONS=12 DURATION=600 tests/traffic.sh` | 509 req légitimes sur 10 min |
| Taux de faux positifs | `SESSIONS=30 ACTIONS=12 DURATION=600 tests/measure-fp.sh` | **0,00 % (0/509 sur 10 min)** |

Détail de la qualification des alertes et du protocole de mesure :
`docs/alert-qualification-report.md`.

## Tableaux de bord

- **Grafana** (http://localhost:3001) : datasource et dashboard
  « SupportDesk -- Observabilité » provisionnés automatiquement
  (`grafana/provisioning/`, `grafana/dashboards/`). Débit, erreurs, latence
  p50/p95/p99, tentatives d'authentification, événements par type et par niveau.
- **Wazuh** (https://localhost) : dashboard « SupportDesk -- Détection »
  versionné (`wazuh/dashboard/supportdesk-detection.ndjson`, importé par
  `wazuh/dashboard/import.sh`) avec filtres par sévérité, timeline, type
  d'événement et source. Guide : `docs/wazuh-dashboard.md`.

## Structure du dépôt

```
.
├── CONTRACT.md                 # contrat technique de l'équipe
├── docker-compose.yml          # pile complète
├── .env.example                # modèle de .env (le vrai .env n'est pas versionné)
├── supportdesk/                # application instrumentée
│   ├── middleware/logger.js    # logs JSON + compteurs
│   └── routes/metrics.js       # définition des métriques et /metrics
├── prometheus/prometheus.yml
├── grafana/                    # datasource et dashboards
├── wazuh/
│   ├── config/                 # configuration manager, indexer, dashboard
│   ├── decoders/
│   ├── rules/
│   ├── dashboard/              # saved objects du dashboard Wazuh + import.sh
│   └── tests/samples/          # données d'entraînement rejouées par tests/wazuh-rules.sh
├── attacks/                    # Attack Plans, runbooks, scénarios, dry-run
├── tests/
│   ├── functional/endpoints.sh # test fonctionnel des endpoints critiques
│   ├── non-functional/         # performance, sécurité, disponibilité
│   ├── check_log_contract.sh   # conformité des logs au contrat
│   ├── wazuh-rules.sh          # règles Wazuh rejouées sur les échantillons
│   └── traffic.sh / measure-fp.sh
└── docs/
    ├── log-schema.json         # JSON Schema d'une ligne de log
    ├── wazuh-dashboard.md
    └── alert-qualification-report.md
```

## Démonstration

Déroulé conseillé pour la démo live (`docs/demo.md` pour le script détaillé) :

1. `docker compose up -d` puis `tests/non-functional/availability.sh` (tout healthy).
2. Ouvrir Grafana et le dashboard Wazuh côte à côte.
3. `./attacks/dry-run.sh` : montrer une alerte apparaître en direct.
4. Jouer un scénario (p. ex. SQLi), pointer l'alerte dans Wazuh et le pic
   d'événements WARN dans Grafana.
5. `tests/measure-fp.sh` : montrer 0 faux positif sur le trafic légitime.
