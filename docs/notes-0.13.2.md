# LibreDS 0.13.2 — notes de version

Version de correction, sans migration.

## Correction

- **Adhésion automatique** : si le service s'arrête pendant une évaluation (redémarrage, mise à jour), l'état de la
  règle (dernière évaluation, membres ajoutés et retirés) et l'entrée d'audit `auto_group.sync` sont tout de même
  enregistrés quand les membres ont déjà changé. Avant, ce changement de membres pouvait manquer dans l'audit
  (les membres eux-mêmes restaient corrects).

## Mise à jour

```bash
sudo apt update && sudo apt install libreds
```
