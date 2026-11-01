# CONTRACT.md

- Version : 1.2
- Date : 2026-11-01
- Auteurs : Hugo
- Statut : validé par l'équipe (voir 8.4)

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
| `endpoint` | string | oui | Chemin demandé, **sans** query string, tel que reçu (non décodé) | `/tickets/search` |
| `status_code` | int | oui | Code HTTP de la réponse | `302` |
| `duration_ms` | number | oui | Durée de traitement en millisecondes | `12.4` |
| `message` | string | oui | Texte lisible court décrivant l'événement | `login failed` |
| `user` | string | non | Identifiant connu à ce moment : e-mail saisi sur les événements de login, `username` de session ensuite. Absent si anonyme | `jdupont` |
| `user_id` | int | non | ID de l'utilisateur en session. Absent si anonyme | `2` |
| `user_role` | string | non | Rôle de session (`user` ou `admin`) | `user` |
| `resource_id` | int | non | ID de la ressource ciblée (ticket) | `3` |
| `resource_owner` | int | non | ID de l'utilisateur propriétaire de la ressource | `3` |
| `is_owner` | boolean | non | `true` si `user_id` = `resource_owner`. Présent uniquement quand `resource_owner` est connu (voir 1.4) | `false` |
| `user_agent` | string | non | En-tête `User-Agent`, brut, tronqué à 256 caractères (permet de repérer les outils d'attaque) | `sqlmap/1.8` |
| `x_forwarded_for` | string | non | En-tête `X-Forwarded-For`, brut, tronqué à 256 caractères. Montre ce que `source_ip` a interprété (voir 1.4) | `203.0.113.42, 10.0.0.9` |
| `referer` | string | non | En-tête `Referer`, brut, tronqué à 256 caractères | `http://localhost:3000/tickets` |
| `content_type` | string | non | En-tête `Content-Type` de la requête, brut, tronqué à 256 caractères. Permet de savoir comment `body` a été interprété | `application/x-www-form-urlencoded` |
| `host` | string | non | En-tête `Host`, brut, tronqué à 256 caractères | `localhost:3000` |
| `query` | string | non | Query string brute (encodée, non décodée), tronquée à 1024 caractères | `status=open'--` |
| `body` | string | non | Corps de la requête sérialisé en JSON, **secrets masqués** (voir 1.4), tronqué à 1024 caractères | `{"search":"' OR 1=1--"}` |
| `input_truncated` | boolean | non | `true` si au moins un champ d'entrée (`query`, `body`, en-têtes) a été tronqué. **Absent** sinon (jamais `false`) | `true` |

Règles générales :

- Un champ non applicable est **omis** (jamais `null` ni chaîne vide).
- Les noms sont en `snake_case`.
- Ajouter un champ est compatible (version mineure). Renommer ou supprimer un champ change la version majeure du contrat.
- Chaque ligne est produite par `JSON.stringify` d'un objet. Un retour à la ligne, un guillemet ou tout autre caractère de contrôle saisi par un utilisateur est donc échappé et **ne peut pas forger une fausse ligne de log** (voir 1.4).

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

### 1.4 Décisions validées

- **Échec de login** : le serveur répond 302 dans les deux cas (succès et échec). Seul `event_type` distingue les deux, jamais `status_code`. La route `/login` signale le résultat (par exemple `res.locals.event_type = 'auth_failure'`), car le middleware seul ne le sait pas.
- **Secrets masqués** : dans `body`, la valeur de toute clé dont le nom est `password`, `new_password`, `current_password`, `confirm_password`, `token`, `csrf` ou `_csrf` (comparaison insensible à la casse) est remplacée par `"***"` avant écriture. Aucun mot de passe n'apparaît dans les logs. Les en-têtes `Cookie` et `Authorization` ne sont **jamais** journalisés (voir 1.6).
- **`source_ip` et `remote_addr`** : l'application a `trust proxy` activé, donc `req.ip` suit `X-Forwarded-For` et un attaquant peut le falsifier. On logue les deux, plus l'en-tête brut dans `x_forwarded_for`. Dans Docker, `remote_addr` est souvent l'IP de la passerelle du bridge (ex. `172.18.0.1`) quand le client est sur l'hôte.
- **`resource_owner` et `is_owner`** : le middleware ne connaît pas le propriétaire d'un ticket. La route le dépose dans `res.locals` (ex. `res.locals.resource_owner = ticket.created_by`) et le middleware le lit à la fin de la requête (`res.on('finish')`). Il calcule alors `is_owner`. Ce booléen existe parce qu'une règle Wazuh **ne sait pas comparer deux champs entre eux** : sans lui, l'IDOR serait indétectable sur un événement isolé. Le log ne dit pas « attaque », il dit seulement un fait (le demandeur n'est pas le propriétaire). Les administrateurs ont le droit d'exporter n'importe quel ticket : c'est la règle de détection qui les exclut (`user_role`), pas le log.
- **Encodage des entrées** : `query` et `endpoint` sont journalisés **bruts**, tels que reçus. Aucun champ décodé n'est ajouté (décision : un seul champ par entrée, pour ne pas dupliquer les payloads). Les règles doivent donc reconnaître les formes encodées : `..` peut arriver en `%2e%2e`, en `%2E%2E` ou en double encodage `%252e%252e`, une apostrophe en `%27`, un espace en `%20` ou `+`. Les règles de la section 7.4 sont écrites pour matcher ces variantes. `body` est, lui, déjà décodé par le parseur de formulaire d'Express.
- **Troncature** : `query` et `body` sont tronqués à 1024 caractères, les en-têtes à 256. Un attaquant pourrait ajouter du remplissage pour repousser son payload hors de la zone journalisée. Dès qu'un champ est tronqué, `input_truncated` vaut `true` : l'événement reste visible et une règle peut s'en servir (voir 7.4, règle 100530).
- **Corps non formulaire** : l'application n'accepte que les formulaires (`application/x-www-form-urlencoded`) et, si activé, le JSON (`application/json`). Les deux sont sérialisés dans `body`. Un corps `multipart/form-data` ou d'un autre type n'est **pas** parsé : `body` est omis et `content_type` permet de repérer la requête.
- **Injection de logs (log forging)** : la ligne est toujours construite avec `JSON.stringify`, jamais par concaténation de chaînes. Un `\n` saisi dans un champ devient `\\n` dans la ligne, qui reste une seule ligne JSON valide.
- **Fichiers statiques** : `express.static` est monté avant le logger dans `app.js` et répond directement. Les fichiers trouvés (ex. `/bootstrap/...`) ne sont donc pas journalisés. Un fichier introuvable retombe dans le flux normal et produit un `not_found`.
- **`GET /metrics`** n'est ni journalisé ni compté dans les métriques (voir section 6).

### 1.5 Exemples

> Lignes **réellement émises** par l'application (copiées depuis `app.log` le 2026-10-22, non retouchées). Dans Docker, les IP apparaissent au format IPv6 mappé (`::ffff:172.18.0.1`).

Échec de connexion :

```json
{"timestamp":"2026-10-22T10:10:15.240Z","level":"WARN","event_type":"auth_failure","request_id":"ed95d5d1-6ff0-4996-acd1-132c9b21f8fb","source_ip":"::ffff:172.18.0.1","remote_addr":"::ffff:172.18.0.1","method":"POST","endpoint":"/login","status_code":302,"duration_ms":0.7,"message":"Authentication failed for user: admin@supportdesk.local","user":"admin@supportdesk.local","user_agent":"curl/8.22.0","content_type":"application/x-www-form-urlencoded","host":"localhost:3000","body":"{\"email\":\"admin@supportdesk.local\",\"password\":\"***\"}"}
```

Export du ticket d'un autre utilisateur (IDOR : `jdupont`, id 2, exporte le ticket 3 créé par l'utilisateur 3) :

```json
{"timestamp":"2026-10-22T10:05:09.165Z","level":"INFO","event_type":"ticket_export","request_id":"f2322370-78e4-4afa-b17d-2406dc5346c8","source_ip":"10.5.0.1","remote_addr":"::ffff:172.18.0.1","method":"GET","endpoint":"/tickets/3/export","status_code":200,"duration_ms":1.2,"message":"GET /tickets/:id/export -> 200","user":"jdupont","user_id":2,"user_role":"user","resource_id":3,"resource_owner":3,"is_owner":false,"user_agent":"curl/8.22.0","x_forwarded_for":"10.5.0.1","host":"localhost:3000"}
```

Injection SQL sur la recherche :

```json
{"timestamp":"2026-10-22T10:03:29.370Z","level":"INFO","event_type":"ticket_search","request_id":"f6ca1ea6-e6dd-4f0d-982d-4b4183680431","source_ip":"10.4.0.1","remote_addr":"::ffff:172.18.0.1","method":"POST","endpoint":"/tickets/search","status_code":200,"duration_ms":1.9,"message":"POST /tickets/search -> 200","user":"jdupont","user_id":2,"user_role":"user","user_agent":"curl/8.22.0","x_forwarded_for":"10.4.0.1","content_type":"application/x-www-form-urlencoded","host":"localhost:3000","body":"{\"search\":\"' OR 1=1--\"}"}
```

Path traversal avec adresse IP falsifiée (`source_ip` suit `X-Forwarded-For`, `remote_addr` donne la vraie connexion) :

```json
{"timestamp":"2026-10-22T10:03:29.514Z","level":"INFO","event_type":"kb_view","request_id":"c31f4299-6875-43fe-ab28-2c8c00d4eb39","source_ip":"10.6.0.1","remote_addr":"::ffff:172.18.0.1","method":"GET","endpoint":"/kb/view","status_code":200,"duration_ms":2.7,"message":"GET /kb/view -> 200","user":"jdupont","user_id":2,"user_role":"user","user_agent":"curl/8.22.0","x_forwarded_for":"10.6.0.1","host":"localhost:3000","query":"doc=..%2f..%2fpackage.json"}
```

### 1.6 Entrées utilisateur capturées

Toutes les surfaces par lesquelles un client peut envoyer des données à l'application, et ce que le log en conserve.

| surface d'entrée | champ du log | traitement |
|---|---|---|
| Chemin de l'URL (dont paramètres de route `:id`) | `endpoint` | brut, non décodé, sans query string. `:id` est aussi extrait dans `resource_id` quand il désigne un ticket |
| Query string | `query` | brute (encodée), tronquée à 1024 |
| Corps de la requête | `body` | JSON sérialisé, secrets masqués (voir 1.4), tronqué à 1024 |
| `User-Agent` | `user_agent` | brut, tronqué à 256 |
| `X-Forwarded-For` | `x_forwarded_for` | brut, tronqué à 256 |
| `Referer` | `referer` | brut, tronqué à 256 |
| `Content-Type` | `content_type` | brut, tronqué à 256 |
| `Host` | `host` | brut, tronqué à 256 |
| Méthode HTTP | `method` | brute |
| `Cookie`, `Authorization` | **jamais journalisés** | contiennent des secrets de session |
| Autres en-têtes | non journalisés | hors périmètre actuel, ajout possible plus tard (version mineure) |

Paramètres attendus par endpoint, et faille visée :

| endpoint | entrée(s) | champ du log | faille visée |
|---|---|---|---|
| `POST /login` | `email`, `password` (masqué) | `body` (et `user` pour l'e-mail) | brute force |
| `GET /tickets` | `status`, `priority`, `sort` | `query` | injection SQL |
| `POST /tickets/search` | `search` | `body` | injection SQL |
| `GET /tickets/:id` | `:id` | `endpoint`, `resource_id` | |
| `GET /tickets/:id/export` | `:id` | `endpoint`, `resource_id` | IDOR |
| `POST /tickets/:id/comment` | texte du commentaire | `body` | |
| `GET /kb/view` | `doc` | `query` | path traversal |
| `POST /profile` | champs du profil | `body` | |
| `POST /admin/fetch` | `url` | `body` | SSRF |
| tous | en-têtes listés ci-dessus | champs dédiés | contournement d'IP, outils d'attaque |

Les noms exacts des paramètres sont ceux du code de l'application. En cas d'écart constaté entre ce tableau et le code, c'est le tableau qui est corrigé (procédure 8.2).

## 2. Fichier de logs et acheminement vers Wazuh

### 2.1 Fichier de logs

| élément | décision |
|---|---|
| Chemin dans le conteneur | `/var/log/supportdesk/app.log` (identique dans `supportdesk` et dans `wazuh.manager`) |
| Variable d'environnement | `LOG_FILE` (lue par `supportdesk`, voir section 5) |
| Format | une ligne JSON par événement, schéma de la section 1, encodage UTF-8, saut de ligne `\n` à la fin de chaque ligne |
| Contenu du fichier | **uniquement** des lignes JSON, chacune commençant par `{`. Aucun préfixe, aucune trace d'erreur, aucun message de démarrage |
| Création | le logger crée `/var/log/supportdesk/` s'il n'existe pas (`mkdirSync` récursif, mode `0755`) et crée `app.log` vide (mode `0644`) **au démarrage de l'application**, avant la première requête |
| Propriétaire | l'utilisateur de l'application (`node`). Le `Dockerfile` fait un `chown` du dossier si besoin |
| Sortie standard | chaque événement est aussi écrit sur stdout, pour `docker logs`. Les traces d'erreur et messages de démarrage vont **uniquement** sur stdout ou stderr, jamais dans `app.log` |
| Volume partagé | volume Docker nommé `app-logs` : monté en **écriture** dans `supportdesk`, en **lecture seule** dans `wazuh.manager` |
| Rotation | **aucune**. Pour repartir de zéro : `docker compose down -v`. Ne jamais supprimer ni tronquer `app.log` pendant que Wazuh tourne |

### 2.2 Chaîne d'acheminement

```
supportdesk écrit /var/log/supportdesk/app.log
  → volume Docker app-logs (rw côté app, ro côté manager)
  → wazuh.manager : logcollector (<localfile>, log_format json)
  → décodeur JSON natif (champs sous data.*)
  → règle de base 100000 (decoded_as json + location app.log)
  → règles filles 100100 à 100999
  → /var/ossec/logs/alerts/alerts.json
  → wazuh.indexer
  → wazuh.dashboard
```

### 2.3 Décisions d'acheminement

- **Pas d'agent Wazuh.** Le manager lit directement le fichier avec `<localfile>`. Raison : un seul fichier, un seul hôte Docker, un volume partagé suffit. Un agent ajouterait un conteneur, un enrôlement (port 1515) et un point de panne sans bénéfice ici.
- **Même chemin dans les deux conteneurs** : `/var/log/supportdesk/app.log`. La règle de base 100000 et le `<localfile>` en dépendent.
- **Le bloc `<localfile>` arrive dans `ossec.conf` par montage du fichier de configuration complet du manager**, versionné dans le dépôt (`wazuh/config/wazuh_cluster/wazuh_manager.conf`, chemin du compose officiel à confirmer). On ne modifie pas `ossec.conf` à la main dans le conteneur, car la modification serait perdue à la recréation.
- **Les règles arrivent par montage** de `wazuh/rules/supportdesk_rules.xml` vers `/var/ossec/etc/rules/supportdesk_rules.xml` dans le manager.
- **Lecture seule** : le manager ne peut pas modifier `app.log`. Le volume est monté en `:ro`.
- **Redémarrage** : toute modification de `ossec.conf` ou des règles demande un redémarrage du manager (`docker compose restart wazuh.manager`). `wazuh-logtest` permet de tester une règle avant.
- **Un seul format sur ce fichier** : si une ligne n'est pas du JSON valide, le décodeur JSON échoue pour cette ligne et aucune règle ne se déclenche, **sans erreur visible**. D'où la contrainte « uniquement des lignes JSON » en 2.1 et la vérification automatique en section 9.
- **Démarrage tardif du manager** : à vérifier au dry-run si les lignes écrites avant le démarrage du logcollector sont relues. Par prudence, les scénarios de test se lancent **après** que le manager est `healthy`.

### 2.4 Configuration Wazuh (`<localfile>`)

Ce bloc s'ajoute au fichier de configuration du **manager** Wazuh (`ossec.conf` dans le conteneur), monté depuis le repo (voir 2.3).

```xml
<localfile>
  <location>/var/log/supportdesk/app.log</location>
  <log_format>json</log_format>
  <label key="@source">supportdesk</label>
</localfile>
```

### 2.5 Extrait du `docker-compose.yml`

Pour qu'il n'y ait aucune ambiguïté sur les montages :

```yaml
services:
  supportdesk:
    environment:
      LOG_FILE: /var/log/supportdesk/app.log
    volumes:
      - app-logs:/var/log/supportdesk

  wazuh.manager:
    volumes:
      - app-logs:/var/log/supportdesk:ro
      - ./wazuh/rules/supportdesk_rules.xml:/var/ossec/etc/rules/supportdesk_rules.xml
      # + le montage du ossec.conf du compose officiel (voir 2.3)

volumes:
  app-logs:
```

### 2.6 Procédure de vérification (reproductible)

À exécuter dans cet ordre. Une étape qui échoue indique où la chaîne est cassée.

```bash
# 1. L'app écrit bien dans le fichier
docker compose exec supportdesk tail -n 3 /var/log/supportdesk/app.log

# 2. Le manager voit le même fichier (volume partagé)
docker compose exec wazuh.manager tail -n 3 /var/log/supportdesk/app.log

# 3. Le logcollector a pris le fichier en charge
docker compose exec wazuh.manager grep -i supportdesk /var/ossec/logs/ossec.log

# 4. Une vraie ligne est décodée et déclenche la bonne règle
docker compose exec -it wazuh.manager /var/ossec/bin/wazuh-logtest
#    (coller une ligne de wazuh/tests/samples/, vérifier phase 2 : champs data.*,
#     phase 3 : rule.id attendu)

# 5. L'alerte est produite
docker compose exec wazuh.manager grep '"id":"100100"' /var/ossec/logs/alerts/alerts.json
```

Résultat attendu à l'étape 5 : une alerte avec `rule.id`, `rule.level` et `data.event_type` conformes à la section 7.4. L'alerte doit aussi apparaître dans le dashboard Wazuh.

## 3. Services, ports et réseaux

| service | image | port interne | port exposé | réseau(x) |
|---|---|---|---|---|
| `supportdesk` | build local (`./supportdesk`) | 3000 | 3000 | `app-net` |
| `prometheus` | `prom/prometheus:${PROMETHEUS_VERSION}` | 9090 | 9090 | `app-net`, `monitoring-net` |
| `grafana` | `grafana/grafana-oss:${GRAFANA_VERSION}` | 3000 | **3001** | `monitoring-net` |
| `wazuh-certs-generator` | `wazuh/wazuh-certs-generator:0.0.4` | aucun | aucun | aucun (conteneur éphémère) |
| `wazuh.indexer` | `wazuh/wazuh-indexer:${WAZUH_VERSION}` | 9200 | 9200 | `wazuh-net` |
| `wazuh.manager` | `wazuh/wazuh-manager:${WAZUH_VERSION}` | 1514, 1515, 55000 | 1514, 1515, 55000 | `wazuh-net` |
| `wazuh.dashboard` | `wazuh/wazuh-dashboard:${WAZUH_VERSION}` | 5601 | 443 | `wazuh-net` |

> Les ports et noms de services Wazuh sont ceux du compose officiel `single-node`. À recopier depuis le fichier réellement utilisé, et à corriger ici s'ils diffèrent.

Ports à libérer sur l'hôte : 3000, 3001, 9090, 443, 9200, 55000, 1514, 1515.

### Réseaux Docker

| réseau | services | rôle |
|---|---|---|
| `app-net` | `supportdesk`, `prometheus` | Prometheus scrape `supportdesk:3000` |
| `monitoring-net` | `prometheus`, `grafana` | Grafana interroge `prometheus:9090` |
| `wazuh-net` | `wazuh.indexer`, `wazuh.manager`, `wazuh.dashboard` | communication interne de la pile Wazuh |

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

├── CONTRACT.md
├── docker-compose.yml          # pile complète (app + Prometheus + Grafana + Wazuh)
├── .env.example                # versionné, valeurs factices
├── .env                        # NON versionné
├── supportdesk/                # application (code fourni, instrumenté)
├── prometheus/prometheus.yml
├── grafana/
│   ├── provisioning/           # datasource + provider de dashboards (auto-chargés)
│   └── dashboards/             # supportdesk-overview.json
├── wazuh/
│   ├── config/                 # ossec.conf du manager, certificats (non versionnés)
│   ├── decoders/0000-supportdesk_decoder.xml
│   ├── rules/supportdesk_rules.xml
│   ├── dashboard/              # saved objects du dashboard Wazuh + import.sh
│   └── tests/samples/          # données d'entraînement par famille d'attaque (section 9)
├── attacks/                    # Attack Plans, runbooks, scénarios, dry-run
│   ├── lib.sh                  # fonctions partagées (login, wait_alert...)
│   ├── dry-run.sh              # validation de la chaîne (section 2.6)
│   ├── attack-plan-0X-*.md     # plans validés avant attaque
│   ├── scenario-0X-*.sh        # exécution reproductible
│   └── runbooks/runbook-0X-*.md
├── tests/
│   ├── functional/endpoints.sh # test fonctionnel des endpoints critiques (+ couverture)
│   ├── non-functional/         # performance.sh, security.sh, availability.sh
│   ├── check_log_contract.sh   # conformité des logs (section 9)
│   ├── wazuh-rules.sh          # rejoue wazuh/tests/samples/ dans wazuh-logtest
│   ├── traffic.sh              # trafic réaliste de référence
│   └── measure-fp.sh           # mesure du taux de faux positifs
└── docs/
    ├── log-schema.json         # JSON Schema du log (section 9)
    ├── wazuh-dashboard.md       # filtres sévérité/timeline/type/source
    └── alert-qualification-report.md
```

> Note : `prometheus/` et `grafana/` sont à la racine (et non sous `monitoring/`
> comme envisagé au premier jet). Les montages du `docker-compose.yml` suivent
> cette arborescence.

Le compose de la pile Wazuh vient du dépôt officiel `wazuh-docker` (`single-node`). Il est **copié dans ce dépôt** (version figée) et fusionné dans le `docker-compose.yml` racine. Les fichiers de configuration du repo font foi : ce contrat ne les duplique pas, sauf les points repris en 2.5 et 4.4.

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
| `app-logs` | `app.log` | `supportdesk` (rw), `wazuh.manager` (ro) |
| `prometheus-data` | base de séries temporelles | `prometheus` |
| `grafana-data` | base interne de Grafana | `grafana` |
| volumes Wazuh | données de l'indexer et du manager | ceux définis par le compose officiel |

### 4.6 Ordre de démarrage et healthchecks

- Certificats Wazuh : générés **une seule fois** avant le premier démarrage.
- Wazuh : `wazuh.indexer` puis `wazuh.manager` puis `wazuh.dashboard`.
- Monitoring : `supportdesk` puis `prometheus` puis `grafana`.
- Logs : `supportdesk` doit avoir créé `app.log` avant que le manager ne démarre son logcollector. `wazuh.manager` dépend donc aussi de `supportdesk` (`condition: service_healthy`).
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

- Le champ d'adresse s'appelle `source_ip` (nom imposé par le sujet) et non `srcip`. Les règles de corrélation utilisent donc `<same_field>source_ip</same_field>` et non `<same_source_ip />`. **Confirmé au dry-run 2026-10-29.**
- **Une alerte par événement** : quand plusieurs règles enfants de 100000 matchent un même log, Wazuh ne garde que celle du **plus haut niveau** (et non l'ordre du fichier, confirmé au dry-run). Une règle « attribut » large (ex. 100510, outil d'attaque, level 8) ne doit donc pas écraser un événement de base qui alimente une corrélation (auth_failure, not_found...) : 100510 exclut ces `event_type` par `negate`. Voir l'en-tête de `wazuh/rules/supportdesk_rules.xml`.
- Une règle Wazuh ne compare pas deux champs entre eux (d'où `is_owner`, voir 1.4).
- Les champs `query` et `endpoint` sont **bruts** (voir 1.4) : les motifs d'attaque doivent couvrir les formes encodées (`%27`, `%2e%2e`, `%252e`, `%2f`, `+`) en plus des formes claires.
- Les champs de la section 1 sont lus sous `data.*` dans les règles (ex. `data.event_type`). Un champ absent du log (voir règle « champ omis ») ne matche aucune condition : les règles ne doivent pas supposer sa présence.
- Chaque règle déclare un `mitre` quand une technique s'applique.

### 7.4 Correspondance `event_type` vers règles prévues

Implémenté dans `wazuh/rules/supportdesk_rules.xml`. Chaque règle du tableau a
été déclenchée au moins une fois sur attaque réelle (voir
`docs/alert-qualification-report.md`). Règles de base « info » (level 3) non
listées ici : 100305 (export), 100505 (404 isolé), 100525 (XFF présent) ; elles
alimentent les corrélations.

| ID | `event_type` / condition | seuil | level | MITRE (proposé) |
|---|---|---|---|---|
| 100100 | `auth_failure` | 1 événement | 5 | T1110.001 |
| 100110 | `auth_failure`, même `source_ip` | 5 en 60 s | 10 | T1110 |
| 100200 | `ticket_list` ou `ticket_search` avec motif SQL dans `body` ou `query` (`'` ou `%27`, `UNION`, `--`, `OR 1=1`) | 1 événement | 10 | T1190 |
| 100210 | `server_error` sur un endpoint `/tickets` | 1 événement | 7 | T1190 |
| 100300 | `ticket_export` avec `is_owner` = `false` et `user_role` = `user` | 1 événement | 7 | T1190 |
| 100310 | `ticket_export`, même `user`, `resource_id` différents | 10 en 60 s | 10 | T1190 |
| 100320 | `access_denied`, même `source_ip` | 3 en 60 s | 7 | |
| 100400 | `kb_view` avec `..`, `%2e` (toute casse) ou `%252e` dans `query` | 1 événement | 10 | T1190 |
| 100410 | `admin_fetch` dont l'URL cible `localhost`, `127.0.0.1` ou `169.254.` | 1 événement | 12 | T1190 |
| 100500 | `not_found`, même `source_ip` | 15 en 30 s | 8 | T1595.003 |
| 100510 | `user_agent` d'outil (`sqlmap`, `hydra`, `gobuster`, `ffuf`, `nikto`, `nmap`, `dirb`, `wfuzz`, `masscan`), **hors** event_type alimentant une corrélation | 1 événement | 8 | T1595 |
| 100520 | `source_ip` différents pour un même `remote_addr` (rotation de `X-Forwarded-For`) | 5 en 60 s | 8 | bonus |
| 100530 | `input_truncated` = `true` (payload volumineux, évasion possible par remplissage) | 1 événement | 7 | T1190 |
| 100900 | `server_error`, même `source_ip` | 3 en 60 s | 10 | |

Seuils ajustés et validés : le trafic réaliste (`tests/traffic.sh`, 509 requêtes
légitimes sur 10 min) produit **0 faux positif** à ces seuils (`docs/alert-qualification-report.md`).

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
4. Si l'application émet autre chose que ce que le contrat décrit, on corrige **l'un ou l'autre** dans la même modification, jamais seulement le code (voir section 9).

### 8.3 Historique

| version | date | auteur | changement |
|---|---|---|---|
| 0.1 | 2026-10-19 | Hugo | premier jet |
| 0.2 | 2026-10-20 | Hugo | schéma de logs basé sur l'application (ajout de `user_id`, `is_owner`), sections 2 à 8 complétées |
| 0.3 | 2026-10-21 | Hugo | ajout des entrées utilisateur capturées (1.6) et des champs `x_forwarded_for`, `referer`, `content_type`, `host`, `input_truncated`; décisions sur l'encodage, la troncature, le masquage et l'injection de logs (1.4); acheminement complet des logs jusqu'à Wazuh (section 2, ajout 2.2 à 2.6); règle 100530; vérification de conformité (section 9) |
| 1.0 | 2026-10-29 | Hugo | contrat validé par l'équipe; `docs/log-schema.json` et `tests/check_log_contract.sh` écrits; exemples 1.5 remplacés par des lignes réelles |
| 1.1 | 2026-10-29 | Hugo | étapes 2-3 : dry-run OK, 21 règles implémentées et vérifiées sur attaque réelle, correctif 100510 (une alerte/événement, 7.3/7.4), 4 Attack Plans + runbooks, trafic réaliste + mesure FP (0 %), provisioning Grafana, doc dashboard Wazuh, rapport de qualification; structure 4.3 alignée sur le dépôt; `LOG_FILE` corrigé dans le compose |
| 1.2 | 2026-11-01 | Hugo | `LOG_FILE` réellement appliqué dans le compose; noms de services alignés sur le compose (`wazuh.manager`, `wazuh.indexer`, `wazuh.dashboard`); échantillons d'entraînement `wazuh/tests/samples/` + `tests/wazuh-rules.sh` (9.1); dashboard Wazuh versionné (`wazuh/dashboard/`); mesure officielle des faux positifs sur 10 min (0/509); `.env.example` seul modèle (suppression de `.env.exemple`), `node_modules` retiré du dépôt |

### 8.4 Validation

| membre | date | accord |
|---|---|---|
| | | |
| | | |
| | | |

## 9. Vérification de conformité

Le contrat n'a de valeur que si l'application émet **exactement** ce qu'il décrit. Une divergence produit des règles qui ne se déclenchent jamais, sans erreur visible. Cette section définit comment vérifier.

### 9.1 Éléments de vérification

| élément | emplacement | rôle |
|---|---|---|
| JSON Schema du log | `docs/log-schema.json` | décrit les champs, types, champs obligatoires et la liste fermée de `event_type` du tableau 1.1 et 1.2, avec `additionalProperties: false` |
| Script de conformité | `tests/check_log_contract.sh` | lancé sur les vrais logs, échoue si une vérification ci-dessous n'est pas satisfaite |
| Échantillons | `wazuh/tests/samples/*.log` | données d'entraînement au format exact de l'application (conformes au JSON Schema), une famille par fichier (authentification, attaques web, scan, énumération, erreurs, trafic normal), avec les règles attendues en en-tête (`# expect:` / `# max-level:`). Rejouées dans `wazuh-logtest` par `tests/wazuh-rules.sh` |
| Scénario de couverture | `tests/functional/endpoints.sh` | produit et vérifie chaque `event_type` de la liste fermée (couverture 15/15 hors `server_error`, couvert par les attaques) |

### 9.2 Vérifications automatiques

Chaque commande s'exécute sur `app.log` (récupéré par `docker compose cp supportdesk:/var/log/supportdesk/app.log .`) et doit produire la sortie indiquée.

```bash
# 1. Toutes les lignes sont du JSON valide. Attendu : aucune erreur
jq -e . app.log > /dev/null

# 2. Aucune ligne ne commence autrement que par "{". Attendu : 0
grep -vc '^{' app.log

# 3. Champs obligatoires présents. Attendu : sortie vide
jq -c 'select([.timestamp,.level,.event_type,.request_id,.source_ip,.remote_addr,
  .method,.endpoint,.status_code,.duration_ms,.message] | any(. == null))' app.log

# 4. Schéma plat, aucun null, aucune chaîne vide. Attendu : sortie vide
jq -c 'select(to_entries | any(.value == null or .value == "" or
  (.value | type) == "object" or (.value | type) == "array"))' app.log

# 5. event_type dans la liste fermée. Attendu : sortie vide
jq -r '.event_type' app.log | sort -u | grep -vxE \
  'auth_success|auth_failure|logout|ticket_list|ticket_search|ticket_view|ticket_export|ticket_comment|kb_view|profile_update|admin_access|admin_fetch|access_denied|not_found|server_error|http_request'

# 6. Aucun mot de passe en clair. Attendu : 0
grep -ciE 'password\\":\\"[^*]' app.log

# 7. Aucun en-tête secret journalisé. Attendu : 0
grep -ciE '"(cookie|authorization)"' app.log

# 8. Aucune ligne de /metrics. Attendu : 0
jq -c 'select(.endpoint == "/metrics")' app.log | wc -l

# 9. Cohérence logs / métriques : le nombre de lignes d'un event_type
#    correspond à supportdesk_events_total{event_type="..."} sur /metrics
```

### 9.3 Critères de conformité

Le contrat est considéré **conforme** quand :

- les vérifications 1 à 8 donnent le résultat attendu sur un log issu du scénario de couverture ;
- chaque `event_type` de la section 1.2 apparaît au moins une fois dans ce log ;
- les exemples de la section 1.5 sont des lignes réelles de ce log (copiées, pas écrites à la main) ;
- chaque échantillon de `wazuh/tests/samples/` déclenche dans `wazuh-logtest` la règle attendue de la section 7.4 ;
- la procédure 2.6 passe de l'étape 1 à l'étape 5.

Le script est relancé après toute modification du logger, des règles ou de ce contrat.

### 9.4 État actuel

| vérification | statut | date |
|---|---|---|
| JSON Schema écrit (`docs/log-schema.json`) | fait | 2026-10-29 |
| Script `check_log_contract.sh` écrit | fait | 2026-10-29 |
| Logs réels conformes (9.3) | vérifications 1 à 8 OK sur les lignes du logger actuel. `tests/functional/endpoints.sh` couvre 15/15 event_type (hors `server_error`, couvert par les attaques). Restent 17 lignes de l'ancien logger dans le volume courant (`docker compose down -v` pour repartir propre avant la mesure officielle) | 2026-10-29 |
| Exemples 1.5 remplacés par des lignes réelles | fait | 2026-10-29 |
| Échantillons `wazuh/tests/samples/` rejoués dans `wazuh-logtest` (9.3) | `tests/wazuh-rules.sh` : 20/20 PASS, les 20 règles de détection déclenchées, aucune alerte >= 5 sur `normal.log`; échantillons conformes (`check_log_contract.sh -f`) | 2026-11-01 |
| Procédure 2.6 validée de bout en bout (dry-run) | `attacks/dry-run.sh` réussi : log reçu, `event_type` décodé, règles 100110, 100500, 100201 déclenchées | 2026-11-01 |
