# LibreDS 0.13.0 — notes de version

**Adhésion automatique** : des groupes dont LibreDS tient les membres à jour d'après les attributs des
comptes (service, fonction, société, bureau, ville, pays, type d'employé, domaine de l'e-mail, état) et
leur unité d'organisation. Migration `0047`. Documentation : [adhesion-automatique.md](adhesion-automatique.md).

## Console

- Nouvelle page **Politiques → Adhésion automatique** : une règle par groupe, conditions combinées par ET
  ou par OU, opérateurs « est égal à », « est différent de », « commence par », « contient », « fait
  partie de », « est vide », OU avec leurs sous-OU ; **aperçu** des ajouts et retraits avant
  d'enregistrer ; **Réévaluer**, activer ou désactiver, supprimer.
- Le groupe géré porte la mention « Automatique » dans la page Groupes ; ses membres ne s'y modifient plus
  à la main, ni depuis la fiche utilisateur.
- Fiche utilisateur : nouveaux champs **Société**, **Type d'employé**, **Bureau**, **Ville** et **Pays**
  (attributs AD `company`, `employeeType`, `physicalDeliveryOfficeName`, `l`, `co`), affichés dans le
  panneau de l'utilisateur.
- Menu **Mon compte → Mots de passe d'application** : mène à la section de Mon espace (le lien était inactif).

## Fonctionnement

- Évaluation à l'enregistrement, à chaque changement d'un compte dans LibreDS, toutes les 5 minutes et sur
  demande ; sur la console principale seulement.
- Les groupes intégrés et d'administration (et ceux qui en sont membres) ne peuvent pas être gérés ; les
  comptes intégrés et les boîtes partagées ne sont jamais ajoutés.
- Une erreur (groupe ou OU disparus, annuaire injoignable ou vide) ne change rien et s'affiche dans la liste.

## API

- `GET /api/v1/auto-groups`, `GET /api/v1/auto-groups/{id}`, `POST /api/v1/auto-groups/preview`
  (`users.read`) ; `POST /api/v1/auto-groups`, `PATCH|DELETE /api/v1/auto-groups/{id}`,
  `POST /api/v1/auto-groups/{id}/sync` (`groups.write`) ; audit `auto_group.*`.
- `POST /api/v1/groups/{id}/members` sur un groupe géré : `409 managed_group`.
- Utilisateurs : champs `company`, `office`, `city`, `country`, `employee_type` (64 caractères au plus).
- Groupes : champ `auto_membership`.

## Mise à jour

```bash
sudo apt update && sudo apt install libreds
```
