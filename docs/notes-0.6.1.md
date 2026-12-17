# LibreDS 0.6.1 — notes de version

`libreds-cli` en un clic : le certificat SSH quotidien sans taper de commande. Voir [ssh.md](ssh.md).

## Nouveautés

- `libreds-cli ssh login` ouvre la page de validation dans le navigateur (`--no-browser` pour ne pas
  l'ouvrir ; sous Linux, seulement dans une session graphique).
- `libreds-cli ssh login --if-needed` : rien n'est demandé s'il reste un certificat LibreDS valable plus
  d'une heure (dans `ssh-agent` ou dans `~/.ssh/libreds_ed25519-cert.pub`).
- `libreds-cli ssh autostart [--remove]` : lance `ssh login --if-needed` à chaque ouverture de session
  (dossier Démarrage de Windows, `~/.config/autostart` sous Linux, LaunchAgent sous macOS).
- `libreds-cli` refuse de s'exécuter sous `sudo` : le certificat est pour le compte de l'utilisateur, et la
  clé serait écrite dans le dossier de root.

Serveur, agent et compagnon inchangés.

## Mise à jour

Postes des utilisateurs : `sudo apt upgrade` (paquet `libreds-cli`) ou nouvelle archive de la release, puis,
une fois :

```sh
libreds-cli ssh autostart
```
