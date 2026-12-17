# LibreDS 0.6.2 — notes de version

`libreds-cli` pour Windows téléchargeable depuis Mon espace. Voir [ssh.md](ssh.md).

## Nouveautés

- Mon espace, carte **Accès SSH**, bloc **Sur Windows** : bouton **Télécharger libreds-cli.exe** (même
  version que la console, sans passer par GitHub), empreinte SHA-256 et commandes PowerShell prêtes à copier,
  avec l'adresse de la console : installation dans `%LOCALAPPDATA%\Programs\libreds`, premier certificat
  (`ssh login`) et lancement à l'ouverture de session (`ssh autostart`).
- Le paquet `libreds` contient `libreds-cli` pour Windows (amd64) :
  `/usr/share/libreds/agent/libreds-cli-windows-amd64.exe`.
- API : `GET /account/ssh/cli/windows` (session Mon espace) ; `GET /account/ssh` renvoie `cli_windows`
  (empreinte, taille, version) quand le fichier est installé.
- Console : les liens présentés comme des boutons ne sont plus soulignés.

## Mise à jour

```sh
sudo apt update && sudo apt upgrade
```

Sur le contrôleur principal (et le réplica, qui relaie Mon espace au principal). Pas de migration.
