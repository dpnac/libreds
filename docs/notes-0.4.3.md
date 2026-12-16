# LibreDS 0.4.3 — notes de version

Correction : Hydra s'arrêtait encore au démarrage sous systemd.

## Correction

- Avec la 0.4.2, les migrations de Hydra passaient, mais `hydra serve` était arrêté aussitôt
  (`hydra exited: signal: bad system call`) : Hydra appelle `fchownat` sur ses sockets Unix (sans rien
  changer), un appel du groupe `@chown` que le filtre de `libreds.service` interdit avec `@privileged`.
- `libreds.service` autorise `@chown` en plus de `setrlimit`. Le service n'a pas la capacité
  `CAP_CHOWN` : il ne peut toujours pas donner un fichier à un autre utilisateur.
- Vérifié sous un filtre seccomp équivalent à celui de l'unité, sur tout le parcours (migrations,
  applications, connexion, jetons, informations utilisateur, déconnexion) : la 0.4.1 et la 0.4.2
  échouent, la 0.4.3 passe.

## Mise à jour

```sh
sudo apt update && sudo apt upgrade
```

Sur le contrôleur principal seulement. Si vous aviez ajouté une surcharge
(`/etc/systemd/system/libreds.service.d/hydra.conf`), retirez-la :

```sh
sudo rm -f /etc/systemd/system/libreds.service.d/hydra.conf && sudo systemctl daemon-reload && sudo systemctl restart libreds
```
