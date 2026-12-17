# LibreDS 0.5.2 — notes de version

Mot de passe `root` des contrôleurs de domaine géré par LibreDS (LAPS). Voir [laps.md](laps.md#contrôleurs-de-domaine).

## Nouveautés

- Page **Administrateurs locaux (LAPS)** : case **Contrôleurs de domaine** dans les réglages et liste des
  contrôleurs (principal, réplica) avec **Afficher** et **Renouveler**. Mêmes délais que les ordinateurs.
- Le compagnon `libreds-dc` change le mot de passe de `root` (`chpasswd`, mot de passe sur l'entrée
  standard), le garde dans son état (`/etc/libreds-dc/state.json`, lisible par root seulement) jusqu'à ce
  que la console en confirme la réception, puis l'oublie.
- Audit : `dc.laps_change`, `dc.laps_reveal`, `dc.laps_rotate` (jamais le mot de passe).
- API : `GET /controllers/laps`, `POST /controllers/{id}/laps/reveal`, `POST /controllers/{id}/laps/rotate`
  (permission `devices.secrets` pour les deux dernières) ; `POST /dc/policy` accepte le rapport du compagnon.

**Attention** : les mots de passe sont conservés par la console du contrôleur principal. Celui du principal est
illisible quand ce contrôleur est en panne : gardez pour lui un autre accès de secours. Le compte
`Administrator` du domaine n'est pas géré.

## Mise à jour

Sur le contrôleur principal, puis sur le réplica :

```sh
sudo apt update && sudo apt upgrade
```

Migration `0025` (réglage `laps_controllers` et table `controller_laps`). Le paquet `libreds-dc` redémarre le
compagnon. La gestion est désactivée par défaut : cocher **Contrôleurs de domaine** sur la page
Administrateurs locaux (LAPS).
