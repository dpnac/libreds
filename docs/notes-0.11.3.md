# LibreDS 0.11.3 — notes de version

**Détails d'un utilisateur** : un bouton « Détails » sur la fiche d'un utilisateur ouvre une fenêtre avec
tous les attributs que l'annuaire stocke pour le compte. Sans migration.

## Utilisateurs

- Bouton « Détails » en haut de la fiche, à côté de « Fermer ».
- **Principaux** d'abord, avec un libellé en français : `cn`, `sAMAccountName`, `userPrincipalName`,
  `givenName` (prénom), `sn` (nom), `displayName`, `mail`, `proxyAddresses`, `title`, `department`,
  téléphones, `manager`, `description`, DN, `memberOf`, `userAccountControl`, GUID et SID.
- **Tous les autres attributs** ensuite, par ordre alphabétique (attributs Unix, chemins de profil,
  compteurs de connexion, `uSNChanged`…).
- Valeurs lisibles :
  - dates (`pwdLastSet`, `lastLogonTimestamp`, `accountExpires`, `whenCreated`…) en date française,
    avec la valeur brute à côté ; « jamais » pour 0 ou la valeur maximale ;
  - `userAccountControl` et l'état calculé en indicateurs (`NORMAL_ACCOUNT`, `ACCOUNTDISABLE`,
    `DONT_EXPIRE_PASSWORD`…) ;
  - `objectGUID` et `objectSid` sous leur forme habituelle (`S-1-5-21-…`) ;
  - valeurs binaires (descripteur de sécurité, photo, certificats) : taille seulement, copiables en base64.
- Filtre sur le nom, le libellé ou la valeur ; bouton « Copier » par attribut et « Copier tout (LDIF) ».
- Les empreintes de mot de passe et autres secrets (`unicodePwd`, `supplementalCredentials`,
  historiques, mots de passe LAPS…) ne sont jamais renvoyés : Samba ne les donne pas en LDAP et
  LibreDS les écarte en plus.

## API

- `GET /api/v1/users/{id}/attributes` (permission `users.read`) : `{"attributes": [{"name", "kind",
  "values", "decoded"}]}`, `kind` = `text` | `guid` | `sid` | `time` | `flags` | `binary`.
- Lecture seule : comme `GET /users/{id}`, elle n'est pas inscrite dans l'audit.

## Mise à jour

```bash
sudo apt update && sudo apt install libreds
```
