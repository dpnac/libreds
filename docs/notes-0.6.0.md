# LibreDS 0.6.0 — notes de version

Autorité de certification SSH intégrée : certificats courts pour les comptes de l'annuaire, certificats
d'hôte pour les serveurs Linux, commande `libreds-cli`. Voir [ssh.md](ssh.md).

## Nouveautés

- Page **Autorité SSH** (Authentification) : activation, validité des certificats (1 à 24 heures, 12 par
  défaut), clés publiques et ligne `known_hosts`. Clés Ed25519 de l'autorité créées par LibreDS, scellées
  avec la clé maîtresse (pas de step-ca à installer).
- **Mon espace**, carte **Accès SSH** : certificat pour sa propre clé publique, commande `libreds-cli`,
  ligne `known_hosts`. Nouvelle page `/compte/ssh` pour valider une demande de `libreds-cli`.
- Nouveau paquet **`libreds-cli`** (deb, rpm ; archives pour Linux, macOS et Windows) :
  `libreds-cli ssh login` (clé neuve validée dans Mon espace, ajoutée à ssh-agent) et
  `libreds-cli ssh known-hosts`.
- `libreds-agent` 0.6.0 (Linux) : configure sshd (`/etc/ssh/sshd_config.d/libreds.conf`), installe le
  certificat d'hôte (90 jours, renouvelé automatiquement) ; `libreds-agent ssh-principals` n'accepte un
  certificat que pour un compte de l'annuaire, jamais `root` ni un compte local.
- Audit : `ssh.settings_update`, `ssh.user_cert`, `ssh.host_cert`, `ssh.cli_denied`.
- API : `/ssh/settings`, `/ssh/ca`, `/ssh/device`, `/ssh/device/token`, `/account/ssh…` (voir
  [ssh.md](ssh.md#api)).

Les clés `authorized_keys` et les mots de passe continuent de fonctionner.

## Mise à jour

Sur le contrôleur principal, puis sur le réplica, puis sur les serveurs Linux :

```sh
sudo apt update && sudo apt upgrade
```

Migration `0026` (tables `ssh_settings`, `ssh_ca_keys`, `ssh_device_requests`). L'autorité est désactivée
par défaut : l'activer sur la page **Autorité SSH**. Les serveurs dont `/etc/ssh/sshd_config` n'inclut pas
`/etc/ssh/sshd_config.d/*.conf` signalent une erreur dans la console et ne sont pas modifiés.

Postes des utilisateurs : `sudo apt install libreds-cli` (ou archive de la release), puis
`libreds-cli ssh login --url https://<adresse de Mon espace>`.
