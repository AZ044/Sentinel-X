# Script de démonstration

Durée visée : ~10 minutes. Préparer deux fenêtres de navigateur (Grafana +
Wazuh) et un terminal dans le dépôt.

## 0. Avant la démo (à froid)

```bash
sudo sysctl -w vm.max_map_count=262144
docker compose up -d --build
```

Attendre que tout soit healthy (Wazuh : plusieurs minutes au premier démarrage) :

```bash
docker compose ps
wazuh/dashboard/import.sh      # dashboard Wazuh « SupportDesk -- Détection »
```

Ouvrir :
- Grafana : http://localhost:3001 → dashboard « SupportDesk -- Observabilité ».
- Wazuh : https://localhost/app/dashboards#/view/supportdesk-detection
  (filtres sévérité / type d'événement / source en haut, timeline juste dessous).

## 1. Le contexte (1 min)

- Application SupportDesk, cible de laboratoire volontairement vulnérable.
- Deux axes : observabilité (Grafana/Prometheus) et détection (Wazuh).
- Contrat technique commun : `CONTRACT.md`.

## 2. La chaîne de détection fonctionne (2 min)

```bash
./attacks/dry-run.sh
```

Commenter les 4 étapes : log reçu par le manager, event_type décodé, règle
déclenchée, alerte produite. Montrer l'alerte 100110 dans Wazuh (filtrer
`data.source_ip:198.51.100.7`).

## 3. Une attaque de bout en bout (3 min)

```bash
./attacks/scenario-02-sqli.sh      # injection SQL
```

- Wazuh : alerte `rule.id:100201`, `rule.level:10`, MITRE T1190, bonne source.
- Grafana : pic sur le panneau « Événements WARN / ERROR » et sur le débit.
- Montrer que le payload est dans `data.body` et que le mot de passe, lui, est
  masqué (`"***"`).

Enchaîner éventuellement sur l'IDOR (`scenario-03`) ou l'évasion (`scenario-04`,
rotation de X-Forwarded-For détectée via `remote_addr`).

## 4. Pas de faux positifs (2 min)

```bash
tests/measure-fp.sh
```

En démo, la version courte (~2 s) suffit. Mesure officielle (10 min,
`SESSIONS=30 ACTIONS=12 DURATION=600`) : 0 faux positif sur 509 requêtes
légitimes (0,00 %). Expliquer le
protocole (trafic réaliste figé, toute alerte = faux positif par construction)
et renvoyer à `docs/alert-qualification-report.md`.

## 5. Robustesse (1 min)

Les 4 tests de la suite (sujet : 1 fonctionnel + 3 non fonctionnels) :

```bash
tests/functional/endpoints.sh            # 12/12 assertions, couverture event_type 15/15
tests/non-functional/performance.sh      # ~2000 req/s, 0 échec, p95 ~17 ms
tests/non-functional/security.sh         # secrets masqués, /metrics propre...
tests/non-functional/availability.sh     # services healthy (--restart pour la reprise)
tests/wazuh-rules.sh                     # 20/20 : règles rejouées sur les données d'entraînement
```

## 6. Conclusion (1 min)

- 21 règles, 9 patterns d'attaque, dwell time 1-2 s.
- Tout est versionné et reproductible : code, compose, règles, plans, runbooks,
  scripts de test, dashboards.
- Pour repartir de zéro : `docker compose down -v`.
