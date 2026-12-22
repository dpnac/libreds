# LibreDS 0.18.0 — notes de version

**Mises à jour depuis la console** : la console installe une nouvelle version de LibreDS sur son serveur,
puis sur chaque contrôleur, après une sauvegarde. Migration `0052`.
Documentation : [mises-a-jour.md](mises-a-jour.md).

## Console

- Nouvelle page **Administration › Mises à jour** :
  - carte **Console** : version installée, version publiée, dernière vérification, bouton
    **Mettre à jour en …** et **Rechercher maintenant** ;
  - tableau **Contrôleurs** : version de chaque contrôleur, bouton **Mettre à jour en …** (version de la
    console) ou raison qui l'empêche ;
  - **Historique** : versions, sauvegarde, état, durée, paquets installés et fin du journal d'APT.
- Confirmation par un code de double authentification ; case **Mettre à jour sans sauvegarde** si aucune
  sauvegarde n'est configurée.
- Pendant la mise à jour de la console, la page attend son redémarrage puis propose de se recharger.
- Accueil, Supervision et Contrôleurs de domaine renvoient vers la page quand une version est disponible.
- Sauvegardes : origine « avant une mise à jour ».

## Serveur

- `libreds-update.path` et `libreds-update.service` (paquet `libreds`) : seule unité de LibreDS en root,
  elle n'installe que les paquets LibreDS déjà présents, à la version demandée.
- Compagnon : tâche `update` (`libreds-dc update-run` dans une unité systemd séparée), état renvoyé dans
  la santé du contrôleur.
- Sauvegarde avant chaque mise à jour (reprise si une sauvegarde a réussi il y a moins d'une heure) ; son
  échec annule la mise à jour.

## API

- `GET /api/v1/updates` (`system.read`), `POST /api/v1/updates/check` (`settings.write`, audit
  `update.check`).
- `POST /api/v1/updates/console` et `POST /api/v1/updates/controllers/{id}` (nouvelle permission
  `updates.install`, « * » seulement ; `current_code` exigé), audit `update.start`, `update.finish`.

## Mise à jour

Cette version s'installe encore à la main, sur la console puis sur chaque contrôleur :

```bash
sudo apt update && sudo apt upgrade
```

Les versions suivantes pourront être installées depuis la console. Vérifiez que le service est actif :

```bash
systemctl status libreds-update.path
```
