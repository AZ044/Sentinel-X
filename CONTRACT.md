# CONTRACT.md

- Version : 0.1
- Date : 2026-10-20
- Auteurs : Hugo
- Statut : à valider 

>Ce document donne une vision globale des décisions techniques prises pour l'application web et son infrastructure. Il permet à l'équipe de se mettre d'accord et de se baser sur les mêmes choix pour travailler en parallèle.

## 1. Schéma des logs

L'application écrit **une ligne JSON par événement HTTP**, au schéma **plat** (pas d'objets imbriqués), pour rester compatible avec le décodeur JSON natif de Wazuh. Dans les alertes Wazuh, ces champs apparaissent sous `data.*` (ex. `data.event_type`).

### 1.1 Champs

| champ | type | obligatoire | description | exemple |
|---|---|---|---|---|
| `timestamp` | string | oui | Date de fin de requête, ISO 8601 UTC avec `Z` (`new Date().toISOString()`) | `2026-10-20T12:00:00.000Z` |
| `level` | string | oui | `INFO`, `WARN` ou `ERROR` (voir 1.3) | `WARN` |
| `event_type` | string | oui | Catégorie de l'événement, liste fermée (voir 1.2) | `auth_failure` |
| `request_id` | string | oui | UUID unique par requête, pour relier log, alerte et métrique | `3f2b8c1e-5d4a-4b7e-9c1a-0e2f6a8d1b34` |
| `source_ip` | string | oui | IP du client selon `req.ip` (suit `X-Forwarded-For`, donc falsifiable, voir 1.4) | `172.18.0.1` |
| `remote_addr` | string | oui | IP réelle de la connexion TCP (`req.socket.remoteAddress`), non falsifiable | `172.18.0.1` |
| `method` | string | oui | Méthode HTTP | `POST` |
| `endpoint` | string | oui | Chemin demandé, **sans** query string | `/tickets/search` |
| `status_code` | int | oui | Code HTTP de la réponse | `302` |
| `duration_ms` | number | oui | Durée de traitement en millisecondes | `12.4` |
| `message` | string | oui | Texte lisible court décrivant l'événement | `login failed` |
| `user` | string | non | Identifiant connu à ce moment : e-mail saisi sur les événements de login, `username` de session ensuite. Absent si anonyme | `jdupont` |
| `user_id` | int | non | ID de l'utilisateur en session. Absent si anonyme | `2` |
| `user_role` | string | non | Rôle de session (`user` ou `admin`) | `user` |
| `resource_id` | int | non | ID de la ressource ciblée (ticket) | `3` |
| `resource_owner` | int | non | ID de l'utilisateur propriétaire de la ressource | `3` |
| `is_owner` | boolean | non | `true` si `user_id` = `resource_owner`. Présent uniquement quand `resource_owner` est connu (voir 1.4) | `false` |
| `user_agent` | string | non | En-tête `User-Agent` (permet de repérer les outils d'attaque) | `sqlmap/1.8` |
| `query` | string | non | Query string brute, tronquée à 1024 caractères | `status=open'--` |
| `body` | string | non | Corps du formulaire sérialisé en JSON, **mots de passe masqués**, tronqué à 1024 caractères | `{"search":"' OR 1=1--"}` |

Règles générales :

- Un champ non applicable est **omis** (jamais `null` ni chaîne vide).
- Les noms sont en `snake_case`.
- Ajouter un champ est compatible (version mineure). Renommer ou supprimer un champ change la version majeure du contrat.

### 1.2 Valeurs de `event_type`

| event_type | déclencheur | level | faille visée |
|---|---|---|---|
| `auth_success` | `POST /login` réussi (302 vers `/dashboard`) | INFO | |
| `auth_failure` | `POST /login` échoué (302 vers `/login?error=1`) | WARN | brute force |
| `logout` | `GET /logout` | INFO | |
| `ticket_list` | `GET /tickets` | INFO | injection SQL (`status`, `priority`, `sort`) |
| `ticket_search` | `POST /tickets/search` | INFO | injection SQL (`search`) |
| `ticket_view` | `GET /tickets/:id` | INFO | |
| `ticket_export` | `GET /tickets/:id/export` | INFO | IDOR |
| `ticket_comment` | `POST /tickets/:id/comment` | INFO | |
| `kb_view` | `GET /kb/view?doc=` | INFO | path traversal |
| `profile_update` | `POST /profile` | INFO | |
| `admin_access` | `GET /admin` | INFO | |
| `admin_fetch` | `POST /admin/fetch` (URL dans `body`) | INFO | SSRF |
| `access_denied` | réponse 403 | WARN | élévation de privilèges |
| `not_found` | réponse 404 | WARN | scan de répertoires |
| `server_error` | réponse 5xx (handler d'erreur) | ERROR | exploitation ayant cassé l'app |
| `http_request` | toute autre requête (ex. `/dashboard`) | INFO | |

Un événement a **un seul** `event_type`. Si plusieurs s'appliquent, on garde le plus spécifique (`auth_failure` l'emporte sur `http_request`).

### 1.3 Niveaux

- `INFO` : fonctionnement normal.
- `WARN` : comportement suspect ou refusé (échec de login, 403, 404).
- `ERROR` : erreur serveur (5xx).

### 1.4 Décisions à valider

- **Échec de login** : le serveur répond 302 dans les deux cas (succès et échec). Seul `event_type` distingue les deux, jamais `status_code`. La route `/login` signale le résultat (par exemple `res.locals.event_type = 'auth_failure'`), car le middleware seul ne le sait pas.
- **Mots de passe** : le champ `password` du `body` est remplacé par `"***"` avant écriture. Aucun mot de passe n'apparaît dans les logs.
- **`source_ip` et `remote_addr`** : l'application a `trust proxy` activé, donc `req.ip` suit `X-Forwarded-For` et un attaquant peut le falsifier. On logue les deux. Dans Docker, `remote_addr` est souvent l'IP de la passerelle du bridge (ex. `172.18.0.1`) quand le client est sur l'hôte.
- **`resource_owner` et `is_owner`** : le middleware ne connaît pas le propriétaire d'un ticket. La route le dépose dans `res.locals` (ex. `res.locals.resource_owner = ticket.created_by`) et le middleware le lit à la fin de la requête (`res.on('finish')`). Il calcule alors `is_owner`. Ce booléen existe parce qu'une règle Wazuh **ne sait pas comparer deux champs entre eux** : sans lui, l'IDOR serait indétectable sur un événement isolé. Le log ne dit pas « attaque », il dit seulement un fait (le demandeur n'est pas le propriétaire). Les administrateurs ont le droit d'exporter n'importe quel ticket : c'est la règle de détection qui les exclut (`user_role`), pas le log.
- **Fichiers statiques** : `express.static` est monté avant le logger dans `app.js` et répond directement. Les fichiers trouvés (ex. `/bootstrap/...`) ne sont donc pas journalisés. Un fichier introuvable retombe dans le flux normal et produit un `not_found`.
- **`GET /metrics`** n'est ni journalisé ni compté dans les métriques (voir section 6).

### 1.5 Exemples

Échec de connexion :

```json
{"timestamp":"2026-10-20T12:00:00.123Z","level":"WARN","event_type":"auth_failure","request_id":"3f2b8c1e-5d4a-4b7e-9c1a-0e2f6a8d1b34","source_ip":"172.18.0.1","remote_addr":"172.18.0.1","method":"POST","endpoint":"/login","status_code":302,"duration_ms":3.1,"user":"admin@supportdesk.local","body":"{\"email\":\"admin@supportdesk.local\",\"password\":\"***\"}","user_agent":"curl/8.5.0","message":"login failed"}
```

Export du ticket d'un autre utilisateur (IDOR : `jdupont`, id 2, exporte le ticket 3 créé par l'utilisateur 3) :

```json
{"timestamp":"2026-10-20T12:05:41.870Z","level":"INFO","event_type":"ticket_export","request_id":"9a7c4e20-1b3d-4f6a-8e52-7d0c9b1a2f45","source_ip":"172.18.0.1","remote_addr":"172.18.0.1","method":"GET","endpoint":"/tickets/3/export","status_code":200,"duration_ms":4.8,"user":"jdupont","user_id":2,"user_role":"user","resource_id":3,"resource_owner":3,"is_owner":false,"user_agent":"curl/8.5.0","message":"ticket exported"}
```

Injection SQL sur la recherche :

```json
{"timestamp":"2026-10-20T12:09:02.004Z","level":"INFO","event_type":"ticket_search","request_id":"c1d84f7b-6e2a-4a09-b3f1-5a8e7c2d9e60","source_ip":"172.18.0.1","remote_addr":"172.18.0.1","method":"POST","endpoint":"/tickets/search","status_code":200,"duration_ms":6.2,"user":"jdupont","user_id":2,"user_role":"user","body":"{\"search\":\"' OR 1=1--\"}","user_agent":"sqlmap/1.8","message":"ticket search"}
```

## 2. Fichier de logs

| élément | décision |
|---|---|
| Chemin dans le conteneur | `/var/log/supportdesk/app.log` |
| Variable d'environnement | `LOG_FILE` (lue par `supportdesk`, voir section 5) |
| Format | une ligne JSON par événement, schéma de la section 1, encodage UTF-8, saut de ligne `\n` à la fin de chaque ligne |
| Création du dossier | le logger crée `/var/log/supportdesk/` s'il n'existe pas (`mkdirSync` récursif) |
| Sortie standard | chaque événement est aussi écrit sur stdout, pour `docker logs` |
| Volume partagé | volume Docker nommé `app-logs` : monté en **écriture** dans `supportdesk`, en **lecture seule** dans `wazuh-manager` |
| Rotation | **aucune**. Pour repartir de zéro : `docker compose down -v`. Ne jamais supprimer ni tronquer `app.log` pendant que Wazuh tourne |

### Configuration Wazuh (`<localfile>`)

Ce bloc s'ajoute au fichier de configuration du **manager** Wazuh (`ossec.conf` dans le conteneur). Il est monté depuis le repo (chemin du compose officiel à confirmer : `wazuh/config/wazuh_cluster/wazuh_manager.conf`).

```xml
<localfile>
  <location>/var/log/supportdesk/app.log</location>
  <log_format>json</log_format>
  <label key="@source">supportdesk</label>
</localfile>
```

## 3. Services, ports et réseaux

| service | image | port interne | port exposé | réseau(x) |
|---|---|---|---|---|
| `supportdesk` | build local (`./supportdesk`) | 3000 | 3000 | `app-net` |
| `prometheus` | `prom/prometheus:${PROMETHEUS_VERSION}` | 9090 | 9090 | `app-net`, `monitoring-net` |
| `grafana` | `grafana/grafana-oss:${GRAFANA_VERSION}` | 3000 | **3001** | `monitoring-net` |
| `wazuh-certs-generator` | `wazuh/wazuh-certs-generator:0.0.4` | aucun | aucun | aucun (conteneur éphémère) |
| `wazuh-indexer` | `wazuh/wazuh-indexer:${WAZUH_VERSION}` | 9200 | 9200 | `wazuh-net` |
| `wazuh-manager` | `wazuh/wazuh-manager:${WAZUH_VERSION}` | 1514, 1515, 55000 | 1514, 1515, 55000 | `wazuh-net` |
| `wazuh-dashboard` | `wazuh/wazuh-dashboard:${WAZUH_VERSION}` | 5601 | 443 | `wazuh-net` |

> Les ports et noms de services Wazuh sont ceux du compose officiel `single-node`. À recopier depuis le fichier réellement utilisé, et à corriger ici s'ils diffèrent.

Ports à libérer sur l'hôte : 3000, 3001, 9090, 443, 9200, 55000, 1514, 1515.

### Réseaux Docker

| réseau | services | rôle |
|---|---|---|
| `app-net` | `supportdesk`, `prometheus` | Prometheus scrape `supportdesk:3000` |
| `monitoring-net` | `prometheus`, `grafana` | Grafana interroge `prometheus:9090` |
| `wazuh-net` | `wazuh-indexer`, `wazuh-manager`, `wazuh-dashboard` | communication interne de la pile Wazuh |

Wazuh lit les logs de l'application par le **volume partagé** (section 2), pas par le réseau. Les services se joignent par leur **nom de service** (ex. `supportdesk:3000`), jamais par `localhost`.

## 4. Docker

### 4.1 Prérequis de l'hôte (pile complète)

| ressource | minimum |
|---|---|
| Système | Linux, ou Windows avec Docker Desktop |
| Architecture | AMD64 ou ARM64 |
| CPU | 4 cœurs |
| RAM | 8 Go minimum, 12 Go recommandés (l'indexer Wazuh seul demande environ 4 Go de heap) |
| Disque | 60 Go |
| Démarrage de Wazuh | 5 à 15 minutes au premier lancement |

Paramètre noyau obligatoire pour l'indexer Wazuh (`vm.max_map_count` à 262144 minimum) :
>sinon Wazuh et d'autre services peuvent ne pas demarrer correctement.

```bash
# Temporaire
sudo sysctl -w vm.max_map_count=262144

# Permanent (Linux)
echo "vm.max_map_count=262144" | sudo tee /etc/sysctl.d/99-wazuh.conf
sudo sysctl --system
```

Sur Docker Desktop (WSL2), le réglage se fait dans la VM Docker et est à refaire après un redémarrage (procédure : documentation Wazuh).

### 4.2 Versions épinglées

Aucun tag `latest`. Les versions vivent dans le fichier `.env` (section 5) et sont reprises dans le compose.

| variable | valeur | à vérifier |
|---|---|---|
| `WAZUH_VERSION` | `4.14.5` | confirmer dans la documentation Wazuh le jour de la mise en place (branche stable 4.x) |
| `GRAFANA_VERSION` | `13.0.2` | confirmer que le tag existe sur Docker Hub |
| `PROMETHEUS_VERSION` | `v3.11.2` | confirmer que le tag existe sur Docker Hub |

Une fois les trois tags testés ensemble, **on ne les change plus** jusqu'à la démo.

### 4.3 Structure du dépôt

```
.
├── CONTRACT.md
├── docker-compose.yml          # pile complète (app + Prometheus + Grafana + Wazuh)
├── .env.example                # versionné, valeurs factices
├── .env                        # NON versionné
├── supportdesk/                # application (code fourni, instrumenté)
├── monitoring/
│   ├── prometheus/prometheus.yml
│   └── grafana/                # datasource + dashboard versionnés
├── wazuh/
│   ├── config/                 # ossec.conf du manager, certificats (non versionnés)
│   └── rules/supportdesk_rules.xml
├── attacks/                    # Attack Plans et runbooks
├── tests/                      # tests fonctionnels et non fonctionnels
└── docs/
```

Le compose de la pile Wazuh vient du dépôt officiel `wazuh-docker` (`single-node`). Il est **copié dans ce dépôt** (version figée) et fusionné dans le `docker-compose.yml` racine. Les fichiers de configuration du repo font foi : ce contrat ne les duplique pas, sauf le point ci-dessous.

### 4.4 Configuration de Prometheus

Fichier de référence : `monitoring/prometheus/prometheus.yml`.

```yaml
global:
  scrape_interval: 15s

scrape_configs:
  - job_name: 'prometheus'
    static_configs:
      - targets: ['localhost:9090']

  - job_name: 'supportdesk'
    metrics_path: /metrics
    static_configs:
      - targets: ['supportdesk:3000']
```

La cible est le **nom du service** (`supportdesk`), car `localhost` désignerait le conteneur Prometheus lui-même.

### 4.5 Volumes

| volume | contenu | monté dans |
|---|---|---|
| `app-logs` | `app.log` | `supportdesk` (rw), `wazuh-manager` (ro) |
| `prometheus-data` | base de séries temporelles | `prometheus` |
| `grafana-data` | base interne de Grafana | `grafana` |
| volumes Wazuh | données de l'indexer et du manager | ceux définis par le compose officiel |

### 4.6 Ordre de démarrage et healthchecks

- Certificats Wazuh : générés **une seule fois** avant le premier démarrage.
- Wazuh : `wazuh-indexer` puis `wazuh-manager` puis `wazuh-dashboard`.
- Monitoring : `supportdesk` puis `prometheus` puis `grafana`.
- Healthchecks prévus : `supportdesk` (requête sur `/metrics`), `prometheus` (`/-/healthy`), `grafana` (`/api/health`). Pour Wazuh, ceux du compose officiel s'il y en a. Les `depends_on` utilisent `condition: service_healthy` quand un healthcheck existe.

### 4.7 Démarrage

```bash
cp .env.example .env                                  # puis renseigner les secrets
sudo sysctl -w vm.max_map_count=262144                # voir 4.1
docker compose -f generate-indexer-certs.yml run --rm generator   # certificats Wazuh, une seule fois
docker compose up -d --build
```

> La commande exacte de génération des certificats est celle du compose officiel Wazuh retenu : à vérifier par la personne qui intègre Wazuh.

Adresses une fois la pile démarrée : application `http://localhost:3000`, Grafana `http://localhost:3001`, Prometheus `http://localhost:9090`, Wazuh `https://localhost`.

## 5. Variables d'environnement

Les valeurs réelles sont dans `.env` (non versionné). Le dépôt contient `.env.example` avec des valeurs factices. **Aucun secret n'est écrit dans ce contrat.**

| variable | service | défaut | rôle |
|---|---|---|---|
| `PORT` | `supportdesk` | `3000` | port d'écoute de l'application |
| `SESSION_SECRET` | `supportdesk` | voir `.env.example` | secret de signature des sessions Express (secret) |
| `LOG_FILE` | `supportdesk` | `/var/log/supportdesk/app.log` | fichier où le logger écrit les événements JSON |
| `LOG_LEVEL` | `supportdesk` | `INFO` | niveau minimum écrit : `INFO`, `WARN` ou `ERROR` |
| `GF_SECURITY_ADMIN_USER` | `grafana` | `admin` | utilisateur administrateur de Grafana |
| `GF_SECURITY_ADMIN_PASSWORD` | `grafana` | voir `.env.example` | mot de passe administrateur de Grafana (secret) |
| `INDEXER_USERNAME` | `wazuh-*` | voir compose officiel | compte de l'indexer Wazuh |
| `INDEXER_PASSWORD` | `wazuh-*` | voir compose officiel | mot de passe de l'indexer (secret) |
| `API_USERNAME` | `wazuh-*` | voir compose officiel | compte de l'API du manager |
| `API_PASSWORD` | `wazuh-*` | voir compose officiel | mot de passe de l'API (secret) |
| `DASHBOARD_USERNAME` | `wazuh-*` | voir compose officiel | compte de service du dashboard |
| `DASHBOARD_PASSWORD` | `wazuh-*` | voir compose officiel | mot de passe du dashboard (secret) |
| `WAZUH_VERSION` | compose | voir 4.2 | tag des images Wazuh |
| `GRAFANA_VERSION` | compose | voir 4.2 | tag de l'image Grafana |
| `PROMETHEUS_VERSION` | compose | voir 4.2 | tag de l'image Prometheus |

Notes :

- Les noms de variables Grafana (`GF_*`) sont imposés par l'image. Les noms Wazuh sont ceux du compose officiel `single-node` : à vérifier dans le fichier retenu.
- Changer un mot de passe de l'indexer Wazuh ne se limite pas au `.env` : il faut suivre la procédure de la documentation Wazuh (mots de passe hachés dans la configuration de l'indexer). Par défaut, on garde les valeurs du dépôt officiel.
- `docker-compose.yml` fourni avec l'application code `SESSION_SECRET` en dur : à remplacer par `${SESSION_SECRET}`.

## 6. Métriques

| décision | valeur |
|---|---|
| Endpoint | `GET /metrics` sur le port de l'application (3000) |
| Format | texte d'exposition Prometheus (`text/plain; version=0.0.4`) |
| Bibliothèque | `prom-client` (à ajouter dans `package.json` et `package-lock.json`, le Dockerfile utilise `npm ci`) |
| Fréquence de scrape | 15 s |
| Authentification | aucune (environnement de laboratoire) |
| Exclusion | `GET /metrics` n'est ni journalisé ni compté dans les métriques ci-dessous |
| Préfixe | `supportdesk_` pour les métriques applicatives |

### 6.1 Métriques applicatives

| nom | type | labels | description | usage prévu dans Grafana |
|---|---|---|---|---|
| `supportdesk_http_requests_total` | counter | `method`, `route`, `status_code` | requêtes HTTP traitées | débit par route, taux d'erreurs 4xx/5xx |
| `supportdesk_http_request_duration_seconds` | histogram | `method`, `route` | durée de traitement | latence p50/p95/p99, requêtes anormalement lentes |
| `supportdesk_http_requests_in_flight` | gauge | aucun | requêtes en cours | saturation |
| `supportdesk_auth_attempts_total` | counter | `result` (`success` ou `failure`) | tentatives de connexion | pic d'échecs de login (brute force) |
| `supportdesk_events_total` | counter | `event_type`, `level` | une incrémentation par ligne de log émise | cohérence entre logs et métriques, volume par type d'événement |

Buckets de l'histogramme (secondes) : `0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5`.

Les métriques par défaut de `prom-client` (`process_*`, `nodejs_*`) sont activées avec `collectDefaultMetrics()`.

### 6.2 Règles de nommage et de cardinalité

- Noms en `snake_case`, suffixe `_total` pour un compteur, unités de base (`_seconds`).
- Le label `route` contient le **modèle de route** (`/tickets/:id/export`), **jamais** l'URL réelle. Une requête sans route correspondante reçoit `route="unmatched"`.
- **Interdit en label** : IP, utilisateur, `request_id`, identifiant de ticket, contenu de requête. Chacun multiplierait le nombre de séries et ferait exploser Prometheus. Ces informations restent dans les logs.
- Valeurs de `status_code` : le code numérique réel (`200`, `302`, `404`...).

## 7. Conventions Wazuh

### 7.1 Règles personnalisées

- Fichier unique : `wazuh/rules/supportdesk_rules.xml`, monté dans le manager.
- Plage d'IDs réservée : **100000 à 100999**.
- Règle de base `100000` : `decoded_as` = `json` + `location` = `/var/log/supportdesk/app.log`. Toutes les autres règles en dépendent (`if_sid`).
- Préfixe de description : `SupportDesk:`.
- Un bloc d'IDs par famille d'attaque :

| plage | famille |
|---|---|
| 100100 – 100199 | authentification |
| 100200 – 100299 | injection |
| 100300 – 100399 | contrôle d'accès |
| 100400 – 100499 | fichiers et requêtes serveur (path traversal, SSRF) |
| 100500 – 100599 | reconnaissance et scan |
| 100900 – 100999 | erreurs et disponibilité |

- Groupes : `supportdesk` sur toutes les règles, plus `supportdesk_auth`, `supportdesk_injection`, `supportdesk_access`, `supportdesk_recon`, `supportdesk_error`.

### 7.2 Niveaux de sévérité utilisés

| level | signification dans ce projet |
|---|---|
| 3 | information, comportement normal notable |
| 5 | faible : événement suspect isolé |
| 7 | moyen : à examiner |
| 10 | élevé : attaque probable (seuil franchi ou motif d'attaque reconnu) |
| 12 | critique : attaque confirmée ou exploitation réussie probable |

### 7.3 Contraintes de rédaction

- Le champ d'adresse s'appelle `source_ip` (nom imposé par le sujet) et non `srcip`. Les règles de corrélation utilisent donc `<same_field>source_ip</same_field>` et non `<same_source_ip />`. À confirmer au dry-run.
- Une règle Wazuh ne compare pas deux champs entre eux (d'où `is_owner`, voir 1.4).
- Chaque règle déclare un `mitre` quand une technique s'applique.

### 7.4 Correspondance `event_type` vers règles prévues

Proposition de départ, à finaliser par la personne qui écrit les règles.

| ID | `event_type` / condition | seuil | level | MITRE (proposé) |
|---|---|---|---|---|
| 100100 | `auth_failure` | 1 événement | 5 | T1110.001 |
| 100110 | `auth_failure`, même `source_ip` | 5 en 60 s | 10 | T1110 |
| 100200 | `ticket_list` ou `ticket_search` avec motif SQL dans `body` ou `query` (`'`, `UNION`, `--`, `OR 1=1`) | 1 événement | 10 | T1190 |
| 100210 | `server_error` sur un endpoint `/tickets` | 1 événement | 7 | T1190 |
| 100300 | `ticket_export` avec `is_owner` = `false` et `user_role` = `user` | 1 événement | 7 | T1190 |
| 100310 | `ticket_export`, même `user`, `resource_id` différents | 10 en 60 s | 10 | T1190 |
| 100320 | `access_denied`, même `source_ip` | 3 en 60 s | 7 | |
| 100400 | `kb_view` avec `..` ou `%2e` dans `query` | 1 événement | 10 | T1190 |
| 100410 | `admin_fetch` dont l'URL cible `localhost`, `127.0.0.1` ou `169.254.` | 1 événement | 12 | T1190 |
| 100500 | `not_found`, même `source_ip` | 15 en 30 s | 8 | T1595.003 |
| 100510 | `user_agent` contenant `sqlmap`, `hydra`, `gobuster`, `ffuf` ou `nikto` | 1 événement | 8 | T1595 |
| 100520 | `source_ip` différents pour un même `remote_addr` (rotation de `X-Forwarded-For`) | 5 en 60 s | 8 | bonus |
| 100900 | `server_error`, même `source_ip` | 3 en 60 s | 10 | |

Seuils indicatifs : ils seront ajustés avec le script de trafic réaliste pour mesurer les faux positifs.

## 8. Responsabilités et historique

### 8.1 Responsabilités

| domaine | responsable |
|---|---|
| Application : logger, `/metrics`, tests fonctionnels | <à compléter> |
| Monitoring : Prometheus, dashboard Grafana | <à compléter> |
| Détection : pile Wazuh, règles XML, dashboard Wazuh | <à compléter> |
| Attaques : Attack Plans, runbooks, script de trafic | <à compléter> |
| Intégration : `docker-compose.yml` final, `.env.example` | <à compléter> |
| Contrat : mise à jour de ce fichier | <à compléter> |

### 8.2 Procédure de modification

1. Toute modification du contrat est proposée à l'équipe avant d'être appliquée.
2. Un **changement incompatible** (renommer ou supprimer un champ, un `event_type` ou une métrique) passe en version majeure et prévient immédiatement les responsables logger et règles.
3. Chaque modification est ajoutée à l'historique ci-dessous.

### 8.3 Historique

| version | date | auteur | changement |
|---|---|---|---|
| 0.1 | 2026-10-19 | Hugo | premier jet |
| 0.2 | 2026-10-20 | Hugo | schéma de logs basé sur l'application (ajout de `user_id`, `is_owner`), sections 2 à 8 complétées |

### 8.4 Validation

| membre | date | accord |
|---|---|---|
| | | |
| | | |
| | | |