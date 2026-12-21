# Corbeille de l'annuaire

Les utilisateurs, groupes et unités d'organisation (OU) supprimés restent restaurables pendant la durée de
conservation de l'annuaire (180 jours par défaut). Restaurés, ils retrouvent leur **identifiant de sécurité
(SID)** et leur GUID : les droits posés sur les fichiers, les partages et les applications qui les désignent
par leur SID reviennent avec eux.

Page de la console : **Identités → Corbeille**.

## Fonctionnement

Samba AD ne sait pas restaurer les objets de la « corbeille AD » de Windows (fonctionnalité optionnelle
*Recycle Bin*) : LibreDS **ne l'active pas** et s'appuie sur ce que fait tout contrôleur sans elle.

1. Un objet supprimé devient un **objet supprimé** (« tombstone ») rangé dans `CN=Deleted Objects`. L'annuaire
   ne garde que quelques attributs : nom, GUID, SID, identifiant (`sAMAccountName`), type de groupe, dernier
   emplacement (`lastKnownParent`). Le reste (attributs, appartenances, membres) est effacé.
2. Quand la suppression passe par LibreDS (console ou API, départ en un clic compris), LibreDS **note avant de
   supprimer** ce que l'annuaire va effacer, dans sa base (table `recycle_bin`) :
   - utilisateur : nom, prénom, nom affiché, e-mail, alias, UPN, service, fonction, téléphones, société,
     bureau, ville, pays, type d'employé, description, date d'expiration, responsable, état (actif ou non),
     groupes ;
   - groupe : type et étendue, description, e-mail et alias, gestionnaire, membres, groupes parents ;
   - OU : description ;
   - accès aux boîtes partagées (donnés au compte ou au groupe, ou, pour une boîte partagée, ceux des autres).
3. **Restaurer** réanime l'objet supprimé (même SID, même GUID) dans son emplacement d'origine ou dans l'OU
   choisie, puis remet ce que LibreDS avait noté.

Une suppression faite hors de LibreDS (`samba-tool`, outils RSAT) apparaît aussi dans la corbeille, marquée
« sans attributs » : seuls le nom, l'identifiant et le SID reviennent.

Les ordinateurs ne figurent pas dans la corbeille : un poste se rejoint au domaine avec un nouveau jeton.

## Restaurer

Bouton **Restaurer** sur la ligne de l'objet. Selon l'objet :

- **Utilisateur** : le compte est recréé désactivé, puis ses attributs, son responsable, ses groupes et ses
  accès aux boîtes partagées sont remis. Il reçoit un **nouveau mot de passe temporaire**, affiché une seule
  fois, à changer à la première connexion (l'annuaire ne garde jamais l'ancien). Il n'est réactivé que s'il
  était actif avant sa suppression.
  - Compte de service (rangé dans une OU de service) : mot de passe actif tout de suite, à reporter dans
    l'application.
  - Boîte partagée : elle reste désactivée, sans mot de passe utilisable ; ses accès reviennent.
- **Groupe** : type, étendue, description, adresses, gestionnaire, membres et groupes parents.
- **OU** : description. Les objets qu'elle contenait restent dans la corbeille et se restaurent ensuite un par
  un (leur emplacement d'origine redevient disponible).

Ce qui ne peut plus être remis est signalé à la fin, sans bloquer la restauration :

| Avertissement | Cause |
|---|---|
| Adresse utilisée par un autre objet | e-mail ou alias repris entre-temps par un autre compte ou groupe |
| Nom de connexion (UPN) utilisé | UPN repris par un autre compte |
| Responsable / gestionnaire introuvable | le compte désigné a été supprimé |
| Groupe supprimé entre-temps | appartenance non remise |
| Groupe à adhésion automatique | la règle du groupe décide (voir [adhésion automatique](adhesion-automatique.md)) |
| Membre introuvable | membre d'un groupe supprimé entre-temps |

Refus :

- `409 parent_missing` : l'OU d'origine est elle aussi dans la corbeille ; restaurez-la d'abord (lien dans la
  console) ou choisissez une autre OU.
- `409 login_taken` : un objet actif porte déjà le même identifiant (`sAMAccountName`) ;
  `409 name_taken` : un objet du même nom existe déjà dans l'OU choisie.
- `409 shared_mailbox_ou` : seule une boîte partagée peut revenir dans l'OU « Boîtes partagées ».

### Ce qui ne revient pas

Les mots de passe d'application, clés SSH, certificats SSH, cartes à puce, sessions SSO et demandes
d'élévation sont révoqués ou effacés à la suppression du compte, comme pour un départ : ils ne reviennent pas
et sont à redonner. Le mot de passe de l'annuaire non plus (nouveau mot de passe temporaire). Les règles
d'adhésion automatique d'un groupe supprimé sont effacées avec lui.

## Supprimer définitivement

**Supprimer définitivement** (administrateur global, avec un code de l'application d'authentification ou un
code de secours) efface la copie gardée par LibreDS et retire l'objet de la corbeille : il ne peut plus être
restauré depuis la console ni l'API. Samba refuse d'effacer plus tôt l'objet supprimé lui-même (nom, SID) :
l'annuaire l'efface seul à la fin de la durée de conservation. Une trace reste dans le journal d'audit
(`recycle_bin.forget`).

## Durée de conservation

Celle de l'annuaire : attribut `tombstoneLifetime` de
`CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,<domaine>` (180 jours sans valeur). Un objet
dont la durée est dépassée n'est plus proposé. Les copies d'objets que l'annuaire n'a plus (purgés, ou
restaurés hors de LibreDS) sont effacées de la base.

## Permissions

| Action | Permission |
|---|---|
| Voir la corbeille | `users.read` |
| Restaurer un utilisateur ou une OU | `users.write` |
| Restaurer un groupe | `groups.write` |
| Restaurer un objet privilégié (compte lié à un administrateur de la console, membre d'un groupe d'administration, imbriqué compris) | en plus `admins.write` |
| Supprimer définitivement | `recycle_bin.purge` (administrateur global seulement) |

Journal d'audit : `users.restore`, `groups.restore`, `ous.restore` (avec les avertissements, jamais le mot de
passe) et `recycle_bin.forget`.

## API

- `GET /api/v1/recycle-bin` : `lifetime_days` et `objects` (plus récents d'abord).
- `POST /api/v1/recycle-bin/{id}/restore` avec `{}` ou `{"ou": "<DN de l'OU>"}` : `kind`, l'objet restauré
  (`user`, `group` ou `ou`), `password` et `must_change_password` pour un compte, `warnings`.
- `POST /api/v1/recycle-bin/{id}/forget` avec `{"current_code": "123456"}` : `204` ; `422 invalid_current_code`,
  `409 totp_not_enabled`.

`{id}` est le GUID de l'objet supprimé.
