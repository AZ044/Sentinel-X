# Rapport de qualification des alertes

- Date : 2026-11-01 (mesure officielle des faux positifs), 2026-10-29 (scénarios)
- Pile : locale dockerisée (app + Prometheus + Grafana + Wazuh 4.14.5)
- Méthode : scénarios d'attaque (`attacks/`) pour les vrais positifs, trafic
  réaliste (`tests/traffic.sh`) pour les faux positifs.

## 1. Résumé

| indicateur | valeur |
|---|---|
| Règles SupportDesk actives | 21 (plage 100000-100999) |
| Patterns d'attaque couverts | brute force, SQLi (body + query), IDOR + énumération, path traversal, SSRF, scan 404, outil d'attaque, rotation X-Forwarded-For, erreurs serveur |
| Scénarios d'attaque validés | 4 (+ dry-run) |
| **Taux de faux positifs mesuré** | **0,00 % (0 alerte / 509 requêtes légitimes sur 10 min)** |
| Règles validées sur données d'entraînement | 20/20 (`tests/wazuh-rules.sh`) |
| Dwell time (lancement → 1re alerte) | 1 à 2 s selon le scénario |

## 2. Protocole de mesure du taux de faux positifs

- **Outil** : `curl`, piloté par `tests/traffic.sh` (séquentiel, 1 session à la fois).
- **Volume** : 30 sessions × 12 actions, soit **509 requêtes HTTP** légitimes
  réellement émises (login, dashboard et logout inclus ; comptées par le nombre
  de lignes ajoutées à `app.log`).
- **Durée** : **10 minutes** (`DURATION=600`, mesurée : 607 s), soit ~0,8 req/s
  réparties sur 30 sessions, sur une pile stable sans attaque en parallèle.
  La fenêtre dépasse toutes les fenêtres de corrélation (30-60 s) des règles.
- **Contenu** : connexions réussies, navigation tickets, recherches avec des
  termes normaux, consultations, KB, mises à jour de profil, logout. Aucun motif
  d'attaque, User-Agents de navigateurs réels.
- **Comptage** : toute alerte SupportDesk produite pendant la fenêtre est, par
  construction, un faux positif (le trafic est bénin). Script : `tests/measure-fp.sh`.

> Condition de validité (sujet étape 3) : le script de trafic était figé et
> reproductible avant la mesure (aucune modification de `tests/traffic.sh`
> pendant la fenêtre). La dernière attaque (dry-run) s'est terminée plus de
> 60 s avant le début, pour que les fenêtres de corrélation soient vides.

Commande exécutée le 2026-11-01 :

```bash
SESSIONS=30 ACTIONS=12 DURATION=600 tests/measure-fp.sh
```

```
Requêtes légitimes émises      : 509 (lignes ajoutées à app.log)
Alertes SupportDesk nouvelles  : 0  (toutes = faux positifs, trafic bénin)
Taux de faux positifs          : 0.00 %  (0 / 509)
```

**Résultat obtenu : 0 faux positif sur 509 requêtes en 10 minutes → 0,00 %.**
Aucune alerte, pas même informative (niveau 3), n'a été produite.

Une mesure préliminaire plus courte (200 requêtes « au plus vite », ~2 s,
2026-10-29) donnait déjà 0 %.

## 3. Classification vrai / faux positif par règle

Comptes cumulés observés dans `alerts.json` après les 4 scénarios + le dry-run.
« TP » = déclenchée par une attaque réelle ; « FP » = déclenchée par du trafic
légitime.

| rule.id | level | pattern | occurrences | TP/FP | justification |
|---|---|---|---|---|---|
| 100100 | 5 | échec de login | 15 | TP | chaque échec d'un brute force |
| 100110 | 10 | brute force (5/60 s) | 4 | TP | seuil franchi pendant les scénarios/dry-run |
| 100200 | 10 | SQLi query | 2 | TP | payloads encodés dans la query |
| 100201 | 10 | SQLi body | 5 | TP | payloads `OR 1=1`, UNION |
| 100210 | 7 | 500 sur /tickets | 1 | TP | injection ayant cassé la requête |
| 100300 | 7 | IDOR export | 7 | TP | exports `is_owner=false`, `user_role=user` |
| 100305 | 3 | export (base, info) | 6 | info | événement normal servant de base à 100300/100310 |
| 100310 | 10 | énumération (10/60 s) | 2 | TP | 10 tickets distincts exportés |
| 100400 | 10 | path traversal | 1 | TP | `..%2f`, `%2e%2e` dans la query |
| 100410 | 12 | SSRF interne | 3 | TP | URL vers 127.0.0.1 / localhost / 169.254 |
| 100500 | 8 | scan 404 (15/30 s) | 1 | TP | 20 chemins inexistants |
| 100505 | 3 | 404 isolé (base, info) | 22 | info | base de 100500 |
| 100510 | 8 | outil d'attaque (UA) | 54 | TP | UA sqlmap/hydra/gobuster réellement utilisés |
| 100520 | 8 | rotation X-Forwarded-For | 2 | TP | 6 source_ip pour un même remote_addr |
| 100525 | 3 | XFF présent (base, info) | 7 | info | base de 100520 |

> Les règles « info » (level 3 : 100305, 100505, 100525) ne sont pas des
> détections d'attaque : ce sont les événements de base qui alimentent les
> corrélations. Elles ne sont ni TP ni FP ; on peut les masquer du dashboard
> opérationnel en filtrant `rule.level >= 5`.

**Aucune alerte de niveau >= 5 n'a été produite par du trafic légitime.**

## 4. Faux positifs rencontrés et traitement

Aucun faux positif observé sur la fenêtre de mesure (0/509 sur 10 min). Points de
vigilance identifiés et déjà traités :

1. **Règle outil (100510) écrasant les corrélations** — *corrigé.* Avant
   correctif, un échec de login ou un 404 émis par hydra/gobuster était classé
   « outil » (level 8) au lieu d'alimenter le brute force (100110) ou le scan
   (100500), car Wazuh ne garde qu'une alerte par événement (la plus haute).
   100510 exclut désormais par `negate` les `event_type` qui alimentent une
   corrélation (CONTRACT.md 7.4, en-tête des règles). Vérifié au dry-run.
2. **Recherches légitimes contenant une apostrophe** — risque théorique de faux
   positif sur 100200/100201 (motif `'`). Non observé : le trafic de référence
   n'en produit pas. Si des recherches métier contiennent des apostrophes,
   restreindre le motif aux combinaisons SQL (`' OR`, `' UNION`, `'--`) plutôt
   qu'à l'apostrophe seule, et re-mesurer.

## 5. Reproduire ce rapport

```bash
# Vrais positifs
./attacks/dry-run.sh
./attacks/scenario-01-bruteforce.sh
./attacks/scenario-02-sqli.sh
./attacks/scenario-03-idor-enum.sh
./attacks/scenario-04-recon-ssrf.sh

# Faux positifs (sur pile stable, sans attaque en parallèle)
SESSIONS=30 ACTIONS=12 DURATION=600 tests/measure-fp.sh

# Règles rejouées sur les données d'entraînement (wazuh/tests/samples/)
tests/wazuh-rules.sh
```
