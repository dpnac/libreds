# LibreDS 0.11.4 — notes de version

**Boîtes partagées** : une adresse commune (`contact@`, `compta@`…) que plusieurs personnes lisent et
utilisent depuis leur propre messagerie, avec leur compte. LibreDS gère la boîte et ses droits ; le
serveur de messagerie (Dovecot, Postfix) les applique avec la nouvelle commande `libreds mail-sync`.
Migration `0045`.

## Console

- Nouvelle page **Identités → Boîtes partagées** : création (nom, adresse, alias), modification,
  suppression, et fenêtre *Accès* pour donner à des utilisateurs ou à des groupes :
  - **Lecture** (lire, marquer comme lu) ou **Accès complet** (aussi classer, supprimer, créer des dossiers) ;
  - **Envoyer en tant que** la boîte (son adresse et ses alias comme expéditeur).
- Une boîte est un compte **désactivé** de l'annuaire, dans l'OU « Boîtes partagées » (créée au premier
  usage), avec un mot de passe aléatoire que personne ne connaît : personne ne s'y connecte.
- Page Utilisateurs : état « Boîte partagée » ; ni réinitialisation du mot de passe, ni réactivation, ni
  déplacement, ni départ pour ces comptes (lien vers la gestion de leurs accès).
- Un groupe donne ses droits à ses membres actifs, groupes imbriqués compris ; une personne présente
  plusieurs fois garde le droit le plus large. Supprimer un utilisateur ou un groupe retire ses accès.

## Serveur de messagerie

- `libreds mail-sync` (même binaire, même configuration et même jeton qu'`auth-check`, usage IMAP) :
  - droits IMAP posés par `doveadm acl` sur tous les dossiers de chaque boîte ; ceux des anciens
    membres et des boîtes supprimées sont retirés ;
  - table des expéditeurs autorisés de Postfix (`smtpd_sender_login_maps`) écrite puis `postmap` quand
    elle change : chacun envoie avec ses adresses et celles des boîtes où il a « Envoyer en tant que ».
- Lancée chaque minute par un minuteur systemd. Configuration Dovecot 2.4 et 2.3 (extension `acl`,
  espace de noms partagé), livraison Postfix vers les comptes désactivés des boîtes et restriction
  d'expéditeur : `docs/messagerie.md`, section « Boîtes partagées ».

## API

- `GET|POST /api/v1/shared-mailboxes`, `GET|PATCH|DELETE /api/v1/shared-mailboxes/{id}`,
  `PUT /api/v1/shared-mailboxes/{id}/access` (`users.read` / `users.write`) ; audit
  `shared_mailbox.create`, `.update`, `.delete`, `.access`, `.ou`.
- `GET /api/v1/mail/sync` (jeton d'un client d'authentification avec l'usage IMAP, sinon
  `403 mail_sync_not_allowed`).
- Comptes de l'annuaire : champ `shared_mailbox` ; `409 shared_mailbox` pour réinitialiser le mot de
  passe ou réactiver une boîte, `409 shared_mailbox_ou` pour créer ou déplacer un utilisateur dans l'OU
  des boîtes.

## Mise à jour

```bash
sudo apt update && sudo apt install libreds
```

Sur le serveur de messagerie, remplacez aussi le binaire `libreds` copié pour `auth-check` par celui de
la nouvelle version.
