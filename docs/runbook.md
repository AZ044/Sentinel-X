# Runbooks -- index

Les runbooks d'attaque (commandes + observations + alertes) vivent avec les
Attack Plans dans `attacks/` :

| scénario | Attack Plan | Runbook | Script |
|---|---|---|---|
| Brute force | `attacks/attack-plan-01-bruteforce.md` | `attacks/runbooks/runbook-01-bruteforce.md` | `attacks/scenario-01-bruteforce.sh` |
| Injection SQL | `attacks/attack-plan-02-sqli.md` | `attacks/runbooks/runbook-02-sqli.md` | `attacks/scenario-02-sqli.sh` |
| IDOR / énumération | `attacks/attack-plan-03-idor-enum.md` | `attacks/runbooks/runbook-03-idor-enum.md` | `attacks/scenario-03-idor-enum.sh` |
| Recon / SSRF / évasion (bonus) | `attacks/attack-plan-04-recon-ssrf.md` | `attacks/runbooks/runbook-04-recon-ssrf.md` | `attacks/scenario-04-recon-ssrf.sh` |

Validation de la chaîne de détection : `attacks/dry-run.sh`.
Qualification des alertes et taux de faux positifs : `docs/alert-qualification-report.md`.
