# LibreDS 0.4.2 — notes de version

Correction : Hydra ne démarrait pas sous systemd (incomplète : voir [0.4.3](notes-0.4.3.md)).

## Correction

- Avec les paquets 0.4.0 et 0.4.1, la page **SSO & applications** restait sur « Hydra ne répond pas » et
  le journal répétait chaque minute `Hydra stopped; restarting … hydra migrations: signal: bad system
  call`. Le binaire officiel de Hydra relève sa limite de fichiers ouverts avec l'appel système
  `setrlimit`, que le filtre de `libreds.service` (`SystemCallFilter=~@privileged @resources`) interdit :
  systemd arrêtait Hydra dès son lancement.
- `libreds.service` autorise désormais `setrlimit` (sans privilège, la limite ne peut pas dépasser la
  limite dure) et fixe `LimitNOFILE=65536`. Le reste du durcissement est inchangé.
- Le journal explique désormais un arrêt de Hydra par le filtre d'appels système.

## Mise à jour

```sh
sudo apt update && sudo apt upgrade
```

Sur le contrôleur principal seulement (le service redémarre de lui-même). Hydra démarre dans la minute :
la page **SSO & applications** passe à « En service ». Aucune migration, rien à faire sur les réplicas, les
serveurs et les ordinateurs.
