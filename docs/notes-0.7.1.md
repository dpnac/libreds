# LibreDS 0.7.1 — notes de version

Correction de RADIUS (0.7.0) sur les contrôleurs. Voir [radius.md](radius.md).

## Corrections

- `libreds-dc` : FreeRADIUS refusait la configuration (`Failed parsing configuration item
  "private_key_file"`, `rlm_eap_peap: Failed initializing SSL context`). Le compagnon tourne avec
  `UMask=0077` : le dossier `/etc/freeradius/3.0/libreds` était créé en `0700` et FreeRADIUS, qui lit sa
  configuration en tant que `freerad`, ne pouvait pas lire le certificat. Le dossier est maintenant en
  `0750 root:freerad`, celui du socket (`/run/libreds-dc`) en `0755`, et le socket est rendu au groupe
  `freerad` après l'installation de `freeradius` (le groupe n'existait pas au démarrage du compagnon).
  Les contrôleurs déjà touchés sont réparés à la synchronisation suivante, sans action.
- Le test réel lance désormais FreeRADIUS en tant que `freerad` avec le masque du service, comme en
  production.

## Mise à jour

Sur les deux contrôleurs :

```sh
sudo apt update && sudo apt upgrade
```

Dans la minute qui suit, la carte **Serveurs RADIUS** de la page **Wi-Fi & VPN (RADIUS)** doit passer à
« En service ». Aucune migration.
