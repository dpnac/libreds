# LibreDS 0.9.2 — notes de version

Deux pages jusqu'ici grisées sont disponibles : **Mots de passe** (Politiques) et **Paramètres**
(Administration). La fiche d'un utilisateur gagne l'expiration du mot de passe et du compte. Sans migration.

## Mots de passe

Les politiques que Samba AD applique aux comptes de l'annuaire, lues et modifiées directement dans
l'annuaire (rien n'est copié dans LibreDS).

**Politique du domaine** : longueur minimale (7 à 64), complexité (3 types de caractères sur 4, sans le nom
du compte), historique (0 à 24 anciens mots de passe refusés), expiration (en jours, 0 : jamais), âge minimal
avant un nouveau changement, et verrouillage : nombre d'échecs (0 : jamais), fenêtre de comptage et durée
(0 : jusqu'au déverrouillage par un administrateur, page Utilisateurs).

**Politiques affinées (PSO)** : les mêmes valeurs pour les membres de groupes de sécurité globaux (au moins un
groupe), avec une priorité (la plus basse l'emporte quand plusieurs s'appliquent à un compte). Créer, modifier
(le nom reste), supprimer. Une politique qui vise aussi des comptes définis hors de LibreDS les garde.

Contrôles : âge minimal inférieur à l'expiration, fenêtre de comptage au plus égale à la durée du verrouillage
(sinon l'annuaire refuse), noms de politique sans caractères réservés, nom déjà pris.

Les règles valent pour les mots de passe définis ou changés ensuite ; les mots de passe actuels restent
valables jusqu'à leur expiration.

**Mots de passe temporaires** : générés à la création ou à la réinitialisation d'un compte, ils faisaient
toujours 14 caractères. Si la politique qui s'applique en exige davantage, LibreDS en génère un assez long
(groupes de 4 caractères séparés par des tirets) au lieu d'échouer.

La page demande `users.read` ; modifier, `settings.write` (administrateur global).

## Expiration d'un utilisateur

Dans **Modifier** de la fiche d'un utilisateur (équivalent de `samba-tool user setexpiry`) :

- **Le mot de passe n'expire jamais** : pour un compte de service, la durée maximale de la politique ne
  s'applique plus à ce compte ;
- **Dernier jour d'activité du compte** : le compte ne permet plus de se connecter à partir du lendemain
  (fuseau horaire du serveur) ; « Jamais » retire la date.

La fiche indique la date d'expiration du mot de passe (calculée par l'annuaire selon la politique qui
s'applique), « n'expire jamais », et le dernier jour du compte ; un compte arrivé à échéance apparaît
« Compte expiré » dans la liste.

Sur un compte intégré ou privilégié (compte lié d'un administrateur, membre d'un groupe d'administration),
ces deux réglages demandent le droit de gérer les administrateurs (`admins.write`), comme la réinitialisation
du mot de passe.

## Paramètres

- **Organisation** : nom (affiché par les applications d'authentification pour les TOTP enregistrés
  ensuite) et **format des identifiants** des comptes créés ensuite (les identifiants existants ne changent
  pas), avec un exemple pour chaque format.
- **Domaine**, fixé à l'installation : domaine Active Directory, royaume Kerberos, nom NetBIOS, domaine de
  messagerie (suffixe UPN public), format des adresses e-mail, lien vers les contrôleurs.
- **Instance**, lue dans `/etc/libreds/libreds.yaml` : version, URL de la console, durée de session et
  déconnexion après inactivité, MFA des administrateurs. Le journal d'audit est conservé sans limite et ne
  peut pas être modifié.

La page demande `system.read` ; modifier, `settings.write`.

## API

- `GET /api/v1/password-policy` (`users.read`) : `domain`, `fine_grained` (avec `groups` : id, nom, DN ;
  `others` : entrées qui ne sont pas des groupes), `limits`.
- `PUT /api/v1/password-policy` (`settings.write`) : politique du domaine, toutes les valeurs.
- `POST /api/v1/password-policy/fine-grained`, `PUT` et `DELETE /api/v1/password-policy/fine-grained/{id}`
  (`settings.write`). Codes d'erreur des champs : `out_of_range`, `not_below_max_age`, `above_lockout`,
  `invalid`, `taken`, `required`, `not_found`, `not_global_security`.
- `GET /api/v1/settings` (`system.read`) et `PUT /api/v1/settings` (`settings.write`)
  `{"name": "…", "login_format": "…"}`.
- `PATCH /api/v1/users/{id}` accepte `password_never_expires` et `account_expires` (`AAAA-MM-JJ`, vide :
  jamais) ; un utilisateur renvoie `password_never_expires` et `password_expires`.

Audit : `password_policy.domain`, `password_policy.create`, `password_policy.update`,
`password_policy.delete` (avant/après) ; `settings.update` (seulement si une valeur change) ; `users.update`
pour l'expiration.

## Mise à jour

```bash
sudo apt update && sudo apt install libreds
```

Les contrôleurs n'ont pas besoin d'être mis à jour.
