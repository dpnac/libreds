# LibreDS 0.10.1 — notes de version

Deux ajouts demandés : les **alias d'adresse** des utilisateurs et des groupes de diffusion, et un
**e-mail quand un ordinateur inscrit est prêt**. Migration `0041`.

## Alias d'adresse (Utilisateurs, Groupes)

- Champ **Alias** dans la fiche d'un utilisateur et d'un groupe : une adresse par ligne (ou séparées par
  des virgules), 50 au plus, mises en minuscules, doublons retirés.
- Rangés comme Exchange et Microsoft 365 dans l'attribut `proxyAddresses` de l'annuaire : `SMTP:` pour
  l'adresse principale, `smtp:` pour chaque alias ; les autres valeurs (`X500:`, `SIP:`…) sont gardées.
- **Unicité** : une adresse déjà utilisée par un autre utilisateur ou groupe (adresse principale, alias ou
  UPN) est refusée, avec la ligne en cause.
- Un alias demande une adresse principale (« une adresse e-mail principale est nécessaire »).
- Les alias sont affichés dans la fiche de l'utilisateur et sous le nom du groupe, et pris en compte par
  la recherche.
- Un alias désigne aussi le compte à la connexion (console, SSO, `libreds auth-check`).
- Les adresses d'un compte privilégié (compte lié, groupes d'administration) ne changent qu'avec
  `admins.write` ; un administrateur délégué peut toujours enregistrer la fiche sans les modifier.
- API : `aliases` dans `GET`/`PATCH /users/{id}` et `/groups/{id}` ; audit `users.update` /
  `groups.update` avec les alias avant et après.
- Postfix : exemples `virtual_alias_maps` par LDAP (alias d'utilisateurs, groupes de diffusion) dans
  [docs/messagerie.md](messagerie.md#alias-dadresse).

## E-mail à l'inscription d'un ordinateur (Appareils → Ordinateurs)

- Option **Prévenir par e-mail quand un ordinateur est prêt** à la création d'un jeton, préremplie avec
  l'adresse de l'administrateur connecté ; l'adresse figure dans la liste des jetons.
- Pour chaque ordinateur inscrit avec ce jeton : un e-mail quand l'agent a appliqué sa politique sans
  erreur (nom complet, système, adresses, unité d'organisation, jeton, dates, lien vers la console), et un
  à la première erreur signalée, avec le message. Chacun part une seule fois.
- Le redémarrage qui termine la jonction d'un ordinateur Windows n'est pas compté comme une erreur.
- Envoi par les réglages d'**Envoi d'e-mails** (la console prévient s'ils manquent) ; audit
  `device.notify` (réussi ou non). Le lien vers la console utilise `http.public_url`.
- API : `notify_email` dans `POST /devices/tokens` et la liste des jetons
  (`422 notify_email=invalid` pour autre chose qu'une adresse seule).

## Mise à jour

```bash
sudo apt update && sudo apt install libreds
```

Les contrôleurs et les agents n'ont pas besoin d'être mis à jour.
