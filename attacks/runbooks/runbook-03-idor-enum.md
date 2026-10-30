# Runbook -- IDOR et énumération de tickets

- Attack Plan : `attacks/attack-plan-03-idor-enum.md`
- Script : `attacks/scenario-03-idor-enum.sh`
- Dernière exécution : 2026-10-29, pile locale

## Pré-requis

- Pile démarrée. Variable facultative : `ATTACKER_IP` (défaut 203.0.113.30).
- Compte `jdupont` (user_id 2), propriétaire d'une partie seulement des tickets.

## Commandes

```bash
./attacks/scenario-03-idor-enum.sh

# Équivalent manuel (après login) :
for id in $(seq 1 15); do
  curl -s -b cookies.txt -o /dev/null -w "%{http_code}\n" \
    -H 'X-Forwarded-For: 203.0.113.30' \
    http://localhost:3000/tickets/$id/export
done
```

## Observations

- 15 exports `GET /tickets/:id/export`, tous `200`.
- Chaque export journalise `resource_id`, `resource_owner` et `is_owner`.
  Quand `is_owner=false` et `user_role=user`, c'est un accès non autorisé.
- Aucun contrôle de propriété côté application : IDOR confirmé.

## Alertes déclenchées

| rule.id | level | description | MITRE |
|---|---|---|---|
| 100300 | 7 | IDOR : export d'un ticket d'un autre utilisateur | T1190 |
| 100310 | 10 | énumération : 10 tickets différents exportés en 60 s | T1190 |

Confirmation (extrait réel) :

```
→ règle 100300 : 7 alerte(s) (les exports où is_owner=false)
→ règle 100310 : alerte en <1 s après le 10e ticket distinct
rule.id=100310 level=10 mitre=['T1190']
description: SupportDesk: énumération de tickets, jdupont exporte 10 tickets différents en 60 s
source_ip=203.0.113.30  event_type=ticket_export
```

**Dwell time mesuré** : ~1 s.

## Points d'attention

- 100300 ne compte **pas** les exports des tickets possédés par l'attaquant
  (sur 15 exports, 7 alertes 100300 : les 8 autres tickets appartenaient à
  jdupont ou n'existaient pas).
- Un `admin` qui exporte n'importe quel ticket ne déclenche pas 100300
  (`user_role=user` dans la règle) : comportement légitime, pas de faux positif.

## Remédiation (pour mémoire)

Contrôle d'autorisation côté serveur (l'utilisateur doit être propriétaire ou
admin), identifiants non prédictibles (UUID), rate-limiting sur l'export.
