# LibreDS 0.23.3 — notes de version

**Clés SSH et OpenSSH 10.7** : messages clairs pour les types de clés que LibreDS n'accepte pas, et
`ssh-keygen -t ed25519` indiqué partout où une clé est créée à la main. Sans migration.

OpenSSH 10.7 change le type créé par `ssh-keygen` sans `-t` (ECDSA P-384 au lieu d'Ed25519) et ajoute des
clés post-quantiques composites (`ssh-mldsa87-p384…`). Rien ne casse dans LibreDS : `libreds-cli ssh login`
crée lui-même sa clé Ed25519, les clés ECDSA restent acceptées pour les comptes et les certificats, et la
confiance des serveurs passe par une ligne `@cert-authority` de `known_hosts` (pas de `KnownHostsCommand`).

## Serveur

- **Clés SSH des comptes** (fiche utilisateur, Mon espace) : une clé post-quantique (`ssh-mldsa…`,
  `ssh-slh-dsa…`) est refusée avec le code `post_quantum` au lieu de `invalid`.
- **Certificat SSH depuis Mon espace** (« Avec votre clé ») : même code `post_quantum` pour une telle clé.
- **Clés de chiffrement des sauvegardes** : une clé SSH autre que `ssh-ed25519` ou `ssh-rsa` (ECDSA,
  FIDO `sk-…`) est refusée avec le code `ssh_type`, une clé SSH post-quantique avec `post_quantum` : age ne
  sait pas chiffrer pour elles. Les clés age post-quantiques (`age1pq1…`) restent le bon choix.

## Console

- Messages : « clé post-quantique (ssh-mldsa…) pas encore acceptée : créez une clé avec
  ssh-keygen -t ed25519 » ; pour les sauvegardes, « clé SSH acceptée seulement en ed25519 ou RSA » ou
  « utilisez age-keygen -pq (age1pq1…) ».
- Aides de saisie des clés SSH : `ssh-keygen -t ed25519`.

## Documentation

- `docs/ssh.md` : OpenSSH 10.7 (type par défaut, clés post-quantiques).
- `docs/sauvegarde.md` : création de la clé sous Windows (winget, `icacls`, copie de la clé publique
  avec `Set-Clipboard`), clés SSH acceptées.

## Après la mise à jour

Rien à faire.
