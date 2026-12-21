# LibreDS 0.13.1 — notes de version

Version de confort et de correction, sans migration.

## Console

- **Boîtes partagées** : l'ajout des membres est plus visible.
  - Le bouton de création devient **Créer et ajouter des membres** ; la fenêtre des membres s'ouvre aussitôt.
  - Le bouton **Accès** de chaque boîte et la colonne du tableau deviennent **Membres et accès**.
  - Une boîte sans membre est signalée **Aucun membre** (personne ne la lit).
  - La page vide explique les deux étapes : créer la boîte, puis y ajouter des utilisateurs ou des groupes.

## Correction

- **Adhésion automatique** : si le service s'arrête pendant une évaluation (redémarrage, mise à jour), l'état de la
  règle (dernière évaluation, membres ajoutés et retirés) et l'entrée d'audit `auto_group.sync` sont tout de même
  enregistrés quand les membres ont déjà changé.

## Mise à jour

```bash
sudo apt update && sudo apt install libreds
```
