# LibreDS 0.10.2 — notes de version

**Clés SSH publiques des comptes** : LibreDS les garde sur la fiche de l'utilisateur et les serveurs Linux
les installent, par exemple pour un agent ou un automate qui se connecte par clé. Migration `0042`.

## Clés SSH (Utilisateurs, Mon espace)

- Section **Clés SSH** dans la fiche d'un utilisateur (ajout et modification : `users.write`, et
  `admins.write` pour un compte privilégié) et dans **Mon espace** pour ses propres clés.
- On colle le contenu du fichier `.pub` : ed25519, ECDSA, clés FIDO (`sk-…`), RSA de 2048 bits ou plus.
  DSA, certificats et lignes avec options sont refusés, avec un message précis. 20 clés au plus par compte.
- **Adresses autorisées** par clé (option `from=` d'OpenSSH) : adresses, réseaux CIDR, noms d'hôte, `!` pour
  exclure. Le nom et les adresses se modifient ensuite.
- Clés **suspendues** quand le compte est désactivé ou expiré, rétablies à sa réactivation, effacées à sa
  suppression. Les changements faits hors de LibreDS sont rattrapés toutes les 2 minutes (un compte disparu
  perd ses clés).
- L'ouverture de session reste décidée par les règles d'accès (HBAC) et SSSD.
- Audit `ssh_keys.*` (type, empreinte, nom, adresses ; jamais de clé privée).
- API : `GET`/`POST /users/{id}/ssh-keys`, `PATCH`/`DELETE /users/{id}/ssh-keys/{kid}`, et
  `/account/ssh-keys` pour Mon espace.

## Serveurs Linux (libreds-agent 0.10.2)

- Un fichier par compte dans `/etc/ssh/libreds_authorized_keys/` (nommé comme sshd connaît le compte,
  avec ou sans domaine selon les noms courts), lu à chaque connexion.
- `AuthorizedKeysFile` dans `/etc/ssh/sshd_config.d/libreds.conf` : la valeur en place suivie du dossier de
  l'agent ; les `~/.ssh/authorized_keys` continuent de fonctionner. Écrit avec ou sans l'autorité SSH,
  vérifié par `sshd -t` avant le rechargement.
- L'agent annonce la fonction `ssh_keys` : un agent plus ancien ne reçoit pas les clés et sa politique ne
  change pas.

Procédure pour un agent ou un automate (compte de service, règle d'accès, clé avec adresses autorisées) :
[docs/ssh.md](ssh.md#un-agent-ou-un-automate-qui-se-connecte-par-clé).

## Mise à jour

```bash
sudo apt update && sudo apt install libreds
```

Puis `libreds-agent` sur les serveurs Linux qui doivent recevoir les clés
(`sudo apt install libreds-agent`). Les contrôleurs et les ordinateurs Windows n'ont pas besoin d'être mis
à jour.
