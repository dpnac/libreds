# LibreDS 0.4.7 — notes de version

Vue d'ensemble plus utile : nouvelles versions signalées, base de données « à jour », tâches en échec
acquittables.

## Nouveautés

- **Nouvelle version disponible** : LibreDS lit toutes les 6 heures l'index du dépôt APT dont viennent
  ses paquets (canal `stable`, ou `test` pour une version `-rc`) et la Vue d'ensemble affiche
  « Version X disponible », ou « à jour ». La page Supervision donne la date de la dernière
  vérification et la commande de mise à jour. Seul l'index des paquets est téléchargé : rien sur
  l'instance n'est envoyé. Pour désactiver la vérification (serveur sans accès à Internet) :

  ```yaml
  # /etc/libreds/libreds.yaml
  updates:
    check: false
  ```

- **Base de données** : la carte affiche « à jour » quand toutes les migrations sont appliquées, sinon le
  nombre de migrations en attente. La durée depuis le démarrage n'est plus affichée sur la Vue
  d'ensemble (elle reste dans Supervision).
- **Tâches en échec** : la carte ouvre la Supervision filtrée sur les échecs (une tâche en échec n'est
  plus noyée parmi les tâches récentes). Une tâche examinée peut être **acquittée** (ou toutes avec
  **Tout acquitter**) : elle ne compte plus dans « Tâches en échec » mais reste listée, avec qui l'a
  acquittée et quand. Action tracée dans l'audit (`tasks.acknowledge`).
- Nouvelle permission `tasks.write` (acquitter les tâches en échec), incluse dans le rôle
  Administrateur global. API : `POST /api/v1/tasks/acknowledge` (`ids` ou `all`), `update` dans
  `GET /api/v1/system`.

## Mise à jour

```sh
sudo apt update && sudo apt upgrade
```

Sur le contrôleur principal et le réplica. Migration `0019` (acquittement des tâches).
