# Dashboard Wazuh -- configuration et utilisation

Accès : `https://localhost` (certificat auto-signé, accepter l'exception).
Identifiants : voir `.env` (`DASHBOARD_USERNAME` / `DASHBOARD_PASSWORD`, ou le
compte admin de l'indexer).

Toutes les alertes SupportDesk portent `rule.groups: supportdesk` et un
`rule.id` dans la plage **100000-100999** (CONTRACT.md 7.1). Les champs du log
applicatif sont sous `data.*` (ex. `data.event_type`, `data.source_ip`).

## 0. Dashboard versionné (import en une commande)

Le dashboard **« SupportDesk -- Détection »** est versionné sous forme de
saved objects dans `wazuh/dashboard/supportdesk-detection.ndjson` :

| objet | contenu |
|---|---|
| `supportdesk-filters` | contrôles interactifs : **sévérité** (`rule.level`, plage), **type d'événement** (`data.event_type`), **source** (`data.source_ip`), règle (`rule.id`) |
| `supportdesk-timeline` | **timeline** des alertes, histogramme sur `timestamp` empilé par `rule.level` |
| `supportdesk-severity` | répartition par sévérité |
| `supportdesk-top-rules` | règles déclenchées (`rule.id`, niveau, description) |
| `supportdesk-event-type` | alertes par `data.event_type` |
| `supportdesk-sources` | top `data.source_ip` / `data.remote_addr` |
| `supportdesk-mitre` | techniques MITRE ATT&CK observées |
| `supportdesk-alerts` | recherche enregistrée : détail des alertes de niveau >= 5 |

Tout le dashboard est restreint à `rule.groups:supportdesk`, fenêtre par défaut
24 h, rafraîchissement automatique toutes les 10 s.

```bash
wazuh/dashboard/import.sh            # import (idempotent, écrase la version existante)
wazuh/dashboard/import.sh --export   # ré-exporter après modification dans l'interface
```

Accès direct : `https://localhost/app/dashboards#/view/supportdesk-detection`.

Les sections suivantes expliquent comment retrouver les mêmes filtres à la main.

## 1. Index et recherche

Les alertes arrivent dans l'index `wazuh-alerts-*`. Depuis **Threat Hunting**
(ou *Discover*), sélectionner cet index. Requête de base pour ne garder que
notre application :

```
rule.groups:supportdesk
```

## 2. Les quatre filtres demandés

Le sujet demande un dashboard filtrable par **sévérité, timeline, type
d'événement et source**. Dans la barre de recherche (DQL) :

| filtre | champ Wazuh | exemple de requête |
|---|---|---|
| Sévérité | `rule.level` | `rule.groups:supportdesk and rule.level >= 10` |
| Timeline | sélecteur de temps (en haut à droite) + histogramme | « Last 1 hour », granularité auto |
| Type d'événement | `data.event_type` | `data.event_type:auth_failure` |
| Source | `data.source_ip` / `data.remote_addr` | `data.source_ip:203.0.113.10` |

Ces filtres se combinent, par exemple pour isoler un brute force :

```
rule.groups:supportdesk and rule.level >= 10 and data.event_type:auth_failure
```

## 3. Visualisations à épingler sur le dashboard

Créer un dashboard « SupportDesk -- Détection » avec, au minimum :

1. **Timeline des alertes** : histogramme `count` par `@timestamp`, découpé par
   `rule.level` (empilé). Un pic de niveau 10-12 = attaque probable.
2. **Top sévérités** : camembert ou barres sur `rule.level`.
3. **Top règles déclenchées** : table `rule.id` + `rule.description`, triée par
   count. Vue directe de ce qui se déclenche le plus.
4. **Top sources** : barres sur `data.source_ip` (et une seconde sur
   `data.remote_addr`, pour repérer l'évasion par `X-Forwarded-For`).
5. **Répartition par type d'événement** : barres sur `data.event_type`.
6. **MITRE** : table sur `rule.mitre.id` (techniques observées).

## 4. Correspondance sévérité (CONTRACT.md 7.2)

| rule.level | signification | exemples de règles |
|---|---|---|
| 3 | information | 100305 (export), 100505 (404 isolé), 100525 (XFF présent) |
| 5 | faible, suspect isolé | 100100 (échec login), 100315 (403) |
| 7 | moyen, à examiner | 100210, 100300 (IDOR), 100320, 100530 |
| 8 | élevé (corrélation recon) | 100500 (scan), 100510 (outil), 100520 (rotation XFF) |
| 10 | attaque probable | 100110 (brute force), 100200/100201 (SQLi), 100310, 100900 |
| 12 | critique | 100410 (SSRF interne) |

## 5. Vérifier qu'une alerte remonte (dry-run)

```bash
# Rejouer la chaîne et regarder le fichier d'alertes grossir
./attacks/dry-run.sh
docker compose exec wazuh.manager \
  tail -n 5 /var/ossec/logs/alerts/alerts.json
```

Puis, dans le dashboard, filtrer sur la `source_ip` utilisée par le dry-run
(198.51.100.x) et vérifier la présence des alertes 100110, 100500, 100201.
