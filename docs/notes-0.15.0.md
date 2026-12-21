# LibreDS 0.15.0 — notes de version

**Corbeille de l'annuaire** : les utilisateurs, groupes et unités d'organisation supprimés se restaurent
pendant 180 jours, avec le même SID, leurs attributs, leurs groupes, leurs membres et leurs accès aux boîtes
partagées. Migration `0049`. Documentation : [corbeille.md](corbeille.md).

## Console

- Nouvelle page **Identités → Corbeille** : durée de conservation, objets supprimés (filtre par type,
  recherche), qui les a supprimés, quand, et combien de jours ils restent restaurables (en orange sous
  30 jours).
- **Restaurer** : emplacement d'origine ou autre OU ; si l'OU d'origine est elle aussi dans la corbeille, un
  lien propose de la restaurer d'abord. Un compte restauré reçoit un nouveau mot de passe temporaire, affiché
  une seule fois ; ce qui n'a pas pu être remis (adresse reprise, groupe supprimé…) est listé.
- **Supprimer définitivement** (administrateur global, avec un code de double authentification).
- Les confirmations de suppression des utilisateurs, groupes et OU indiquent que l'objet va dans la corbeille.

## Fonctionnement

- Samba ne sait pas restaurer les objets de la corbeille AD optionnelle de Windows : LibreDS ne l'active pas.
  Il note avant chaque suppression ce que l'annuaire va effacer, puis réanime l'objet supprimé (même SID, même
  GUID) et remet sa copie.
- Les objets supprimés hors de LibreDS apparaissent aussi, « sans attributs » : nom, identifiant et SID
  seulement.
- Ne reviennent pas : l'ancien mot de passe, les mots de passe d'application, clés et certificats SSH,
  cartes à puce et sessions, révoqués à la suppression.

## API

- `GET /api/v1/recycle-bin` (`users.read`), `POST /api/v1/recycle-bin/{id}/restore` (`users.write` ou
  `groups.write` selon l'objet, plus `admins.write` pour un objet privilégié), `POST
  /api/v1/recycle-bin/{id}/forget` (nouvelle permission `recycle_bin.purge`, administrateur global seulement,
  avec `current_code`).
- Audit : `users.restore`, `groups.restore`, `ous.restore`, `recycle_bin.forget` ; famille de webhooks
  `recycle_bin.*`.
- Nouveaux codes d'erreur : `409 parent_missing` (avec `details.parent`), `409 login_taken`.

## Mise à jour

```bash
sudo apt update && sudo apt install libreds
```
