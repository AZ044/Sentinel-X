# Sentinel X -- Observe. Detect. Defend.

<div align="center">
  <strong>Projet de Cybersécurité & Observabilité -- EPITECH</strong><br>
  <em>Supervision des métriques applicatives (Prometheus / Grafana) et détection active des intrusions (Wazuh SIEM).</em>
</div>

---

## 📌 Présentation du Projet

**Sentinel X** répond à un besoin critique des entreprises : face à une vague d'activités suspectes sur une application métier web (tentatives de connexion répétées, requêtes anormales, navigation erratique), passer de l'aveuglement complet à une **visibilité totale** et une **capacité de défense active en temps réel**.

Le projet repose sur la cible d'entraînement **SupportDesk** (Node.js/Express) instrumentée selon un contrat technique rigoureux ([`CONTRACT.md`](CONTRACT.md)) et supervisée par deux piliers :
1. **Observabilité** : Métriques standardisées Prometheus (`/metrics`) visualisées en direct sur un tableau de bord Grafana provisionné.
2. **Détection Active** : Décodeurs et règles personnalisées Wazuh ingérant les journaux structurés en JSON plat (`app.log`) pour qualifier et alerter sur les cyberattaques (MITRE ATT&CK).

---

## 🏗️ Architecture Globale

```mermaid
flowchart TD
    subgraph Clients["Trafic & Attaquants"]
        User["Utilisateur Légitime"]
        Attacker["Attaquant / Script de Test"]
    end

    subgraph Application["Cœur Applicatif (Port 3000)"]
        SD["SupportDesk (Node.js / Express)"]
        LogFile[("/var/log/supportdesk/app.log<br/>(Volume partagé app-logs)")]
        MetricsEndpoint["Endpoint /metrics<br/>(Format Prometheus)"]
    end

    subgraph Monitoring["Pilier Observabilité"]
        Prom["Prometheus (Port 9090)"]
        Graf["Grafana (Port 3001)"]
    end

    subgraph SIEM["Pilier Détection (Wazuh Stack)"]
        WManager["Wazuh Manager<br/>(Décodeur JSON + Règles 100000-100999)"]
        WIndexer["Wazuh Indexer / OpenSearch<br/>(Port 9200)"]
        WDash["Wazuh Dashboard<br/>(Port 443 HTTPS)"]
    end

    User -->|Navigation HTTP| SD
    Attacker -->|Attaques ciblées| SD
    
    SD -->|Logs JSON plats formatés| LogFile
    SD -->|Exposition métriques| MetricsEndpoint

    Prom -->|Scrape périodique (10s)| MetricsEndpoint
    Graf -->|Requêtes PromQL| Prom

    LogFile -->|Ingestion en continu| WManager
    WManager -->|Alertes enrichies| WIndexer
    WDash -->|Visualisation & Threat Hunting| WIndexer
```

---

## 📁 Structure du Dépôt

```text
.
├── CONTRACT.md                     # Contrat technique validé (schéma de log, métriques, règles)
├── README.md                       # Guide complet de démarrage et d'exploitation
├── docker-compose.yml              # Déploiement unifié (SupportDesk + Prometheus + Grafana + Wazuh)
├── .env.example                    # Modèle de variables d'environnement
├── supportdesk/                    # Code source de l'application SupportDesk
│   ├── app.js                      # Point d'entrée de l'application Express
│   ├── middleware/logger.js        # Middleware de journalisation JSON & masquage secrets
│   └── routes/metrics.js           # Exposition des métriques Prometheus (prom-client)
├── prometheus/
│   └── prometheus.yml              # Configuration de collecte (scrape)
├── grafana/
│   ├── provisioning/               # Configuration automatique des sources et dashboards
│   └── dashboards/                 # Dashboard JSON SupportDesk - Observabilité
├── wazuh/
│   ├── config/                     # Configuration Manager, Indexer, Dashboard et certificats
│   ├── decoders/                   # 0000-supportdesk_decoder.xml (décodeur JSON natif)
│   └── rules/                      # supportdesk_rules.xml (21 règles personnalisées)
├── attacks/                        # Plans d'attaque, runbooks et scripts d'exécution
│   ├── lib.sh                      # Fonctions d'aide partagées (curl, vérification d'alerte)
│   ├── attack-plan-01-bruteforce.md# Plan d'attaque formel Brute Force (modèle imposé)
│   ├── runbooks/runbook-01-bruteforce.md # Runbook reproductible (commandes, logs, alertes)
│   └── scenario-01-bruteforce.sh   # Script bash d'exécution du scénario
├── tests/                          # Tests fonctionnels, non-fonctionnels et mesure FP
└── docs/                           # Documentation complémentaire & rapports
    ├── log-schema.json             # Spécification JSON Schema formelle du contrat
    ├── alert-qualification-report.md # Rapport de qualification & taux de faux positifs
    ├── wazuh-dashboard.md          # Guide de configuration du tableau de bord Wazuh
    ├── runbook.md                  # Index des runbooks d'attaque
    └── demo.md                     # Déroulé complet de la démonstration orale
```

---

## ⚙️ Prérequis

- **Docker** Engine (v24+) & **Docker Compose** (v2+)
- **Mémoire virtuelle pour OpenSearch / Wazuh Indexer** (obligatoire sous Linux et WSL2) :
  ```bash
  sudo sysctl -w vm.max_map_count=262144
  ```
  *(Pour rendre ce paramètre persistant : ajouter `vm.max_map_count=262144` dans `/etc/sysctl.conf`).*
- `curl` et `bash` pour l'exécution des scripts de test et d'attaque.

---

## 🚀 Démarrage Rapide

### 1. Configuration des variables d'environnement
Copiez le fichier d'exemple et ajustez les secrets si nécessaire :
```bash
cp .env.example .env
```

### 2. Génération des certificats Wazuh (au premier lancement uniquement)
```bash
docker compose run --rm wazuh-certs-generator
```

### 3. Lancement de la pile complète
```bash
docker compose up -d --build
```

### 4. Vérification de la santé des conteneurs
```bash
docker compose ps
```
> ⏱️ *Note : Les services Wazuh (Indexer et Manager) initialisent leurs index et certificats au premier démarrage, ce qui peut nécessiter de 2 à 3 minutes pour passer à l'état `healthy`.*

---

## 🌐 Points d'Accès & Identifiants

| Service | URL | Identifiants par défaut | Rôle |
|---|---|---|---|
| **SupportDesk** | [http://localhost:3000](http://localhost:3000) | `admin@supportdesk.local` / `admin123`<br>`user@supportdesk.local` / `user123` | Application web cible |
| **Grafana** | [http://localhost:3001](http://localhost:3001) | `admin` / `adminpassword` | Dashboard d'observabilité |
| **Prometheus** | [http://localhost:9090](http://localhost:9090) | *(Accès direct)* | Moteur de séries temporelles & métriques |
| **Wazuh Dashboard** | [https://localhost](https://localhost) | `admin` / `SecretPassword` *(ou kibanaserver)* | Console SIEM & Threat Hunting |

> ⚠️ *Pour l'accès HTTPS à Wazuh Dashboard, un certificat auto-signé est utilisé : acceptez l'avertissement de sécurité de votre navigateur.*

---

## 📊 Observabilité (Grafana & Prometheus)

L'application expose ses métriques sur `/metrics` au format Prometheus textuel :
- `supportdesk_http_requests_total` : Nombre total de requêtes HTTP (labels `method`, `route`, `status_code`).
- `supportdesk_http_request_duration_seconds` : Histogramme des temps de réponse.
- `supportdesk_auth_attempts_total` : Compteur de connexions avec label `result` (`success` / `failure`).
- `supportdesk_events_total` : Événements tracés avec labels `event_type` et `level`.

Le dashboard provisionné **"SupportDesk -- Observabilité"** dans Grafana offre :
1. Le débit de requêtes par seconde et par route.
2. Le taux d'erreur 4xx et 5xx.
3. Les percentiles de latence ($p_{50}$, $p_{90}$, $p_{95}$, $p_{99}$).
4. Le suivi en temps réel des tentatives d'authentification (détection visuelle des pics de brute force).
5. La répartition des événements journalisés par sévérité (`INFO`, `WARN`, `ERROR`).

---

## 🛡️ Détection Active (Wazuh SIEM)

Les journaux applicatifs sont émis au format JSON plat sur une seule ligne dans `/var/log/supportdesk/app.log`. Ils sont décodés par `wazuh/decoders/0000-supportdesk_decoder.xml` et analysés par les 21 règles de `wazuh/rules/supportdesk_rules.xml` (plage d'IDs `100000-100999`).

### Synthèse des règles majeures

| ID Règle | Niveau | Événement / Condition | Famille / Attaque | MITRE ATT&CK |
|---|---|---|---|---|
| **100100** | 5 (Low) | `event_type: auth_failure` (unitaire) | Échec d'authentification | T1110.001 |
| **100110** | 10 (High) | 5 échecs de connexion en 60s pour la même IP | Brute Force / Credential Stuffing | T1110 |
| **100200** | 10 (High) | Motif SQL (`' OR 1=1`, `UNION`, `--`) dans l'URL (`query`) | Injection SQL (GET) | T1190 |
| **100201** | 10 (High) | Motif SQL dans le corps de requête (`body`) | Injection SQL (POST) | T1190 |
| **100300** | 7 (Medium) | Export ticket avec `is_owner: false` et `user_role: user` | IDOR (Broken Object Level Auth) | T1190 |
| **100310** | 10 (High) | 10 exports de tickets différents en 60s | Énumération / Moissonnage de données | T1190 |
| **100400** | 10 (High) | Traversal (`../`, `%2e%2e`, double encodage `%252e`) | Path Traversal / LFI | T1190 |
| **100410** | 12 (Crit) | Requête fetch ciblant `localhost`, `127.0.0.1` ou `169.254.` | Server-Side Request Forgery (SSRF) | T1190 |
| **100500** | 8 (High) | 15 erreurs 404 en 30s pour la même IP | Scan de répertoires / Gobuster / FFUF | T1595.003 |
| **100510** | 8 (High) | User-Agent d'outil d'attaque connu (`sqlmap`, `hydra`...) | Détection d'outil offensif | T1595 |
| **100520** | 8 (High) | Rotation rapide de l'en-tête `X-Forwarded-For` | Tentative d'évasion IP | *(Bonus)* |

---

## 🎯 Plans d'Attaque & Runbooks

Tous les scénarios d'attaque respectent le gabarit formel exigé par le référentiel :

1. **Scénario 01 : Brute Force Authentification**
   - Plan d'attaque : [`attacks/attack-plan-01-bruteforce.md`](attacks/attack-plan-01-bruteforce.md)
   - Runbook pas-à-pas : [`attacks/runbooks/runbook-01-bruteforce.md`](attacks/runbooks/runbook-01-bruteforce.md)
   - Exécution : `./attacks/scenario-01-bruteforce.sh`
2. **Index complet des runbooks et scénarios** : [`docs/runbook.md`](docs/runbook.md)
3. **Rapport de qualification des alertes & validation faux positifs (0.00 %)** : [`docs/alert-qualification-report.md`](docs/alert-qualification-report.md)
4. **Déroulé de démonstration** : [`docs/demo.md`](docs/demo.md)

---

## 🛑 Arrêt & Réinitialisation

- Pour arrêter les conteneurs en conservant les données :
  ```bash
  docker compose down
  ```
- Pour réinitialiser intégralement l'environnement (bases de données, volumes, index Wazuh) :
  ```bash
  docker compose down -v
  ```

