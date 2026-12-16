# LibreDS 0.1.1 — notes de version

Version corrective de la 0.1.0, issue d'une première installation réelle sur une image Debian 13 de
fournisseur cloud (systemd-resolved actif). À installer avant d'ajouter un second contrôleur.

## Corrections

**DNS des contrôleurs avec systemd-resolved**
- Les noms du domaine AD sont confiés à Samba par
  `/etc/systemd/resolved.conf.d/libreds-dc.conf` (`DNS=` et `Domains=~domaine`) au lieu d'être écrits
  dans `/etc/resolv.conf`, que systemd-resolved gère. Auparavant, `kinit` répondait « Cannot find KDC »
  et un réplica ne trouvait pas les enregistrements SRV du principal.
- Le DNS de Samba transmet les noms hors du domaine aux serveurs amont de systemd-resolved
  (`dns forwarder`, sans jamais pointer vers la machine elle-même) : auparavant il n'en avait aucun et
  les clients du domaine ne résolvaient pas les noms extérieurs. Une valeur choisie par l'administrateur
  est conservée.

**Sessions sur les contrôleurs**
- Seuls les membres de **Domain Admins** ouvrent une session (SSH, console) avec un compte du domaine :
  `require_membership_of` dans `/etc/security/pam_winbind.conf`. Auparavant, tout compte du domaine
  s'authentifiait par SSH (redirections de ports comprises) puis recevait `/bin/false`.
- Ces administrateurs reçoivent un shell (`template shell = /bin/bash`) et un dossier personnel créé
  à la première connexion (`/home/DOMAINE/compte`, `pam_mkhomedir`).
- Un réglage existant (`require_membership_of`, `template shell`) est conservé. `sudo` n'est pas
  accordé aux comptes du domaine : utilisez le compte local de la machine.

**Création du domaine**
- Le mot de passe du compte `Administrator` n'expire plus (Samba applique 42 jours par défaut) : il
  n'est utilisé qu'à la création et conservé par LibreDS. Le compte de service `libreds-svc` n'expirait
  déjà pas.
- Assistant : la tuile « URL de la console » annonçait `https://libreds.<domaine AD>`, une adresse que
  rien ne crée ; elle affiche désormais l'adresse de la console en cours d'utilisation.

**Documentation**
- README : dépôt APT, questions de `krb5-config` à l'installation, paquet `libreds-dc` recommandé.
- Plan de recette : vérification des ports de Samba (`ss`), sessions sur les contrôleurs.

## Mise à jour depuis la 0.1.0

Sur chaque serveur (console et contrôleur) :

```sh
sudo apt update && sudo apt upgrade
```

La migration `0013` relance la tâche de liaison de Samba sur chaque contrôleur, une fois son compagnon
`libreds-dc` en 0.1.1 (la console attend qu'il l'annonce) : réglage du DNS et des sessions ci-dessus,
puis **bref redémarrage de Samba** (quelques secondes). Le résultat s'affiche dans la page Contrôleurs
de domaine (tâches du contrôleur).

Sur un domaine créé en 0.1.0, le mot de passe d'`Administrator` expire toujours ; à lancer une fois sur
le contrôleur principal :

```sh
sudo samba-tool user setexpiry Administrator --noexpiry
```

Un fichier ajouté à la main dans `/etc/systemd/resolved.conf.d/` pour le domaine peut être supprimé
(`sudo systemctl restart systemd-resolved` ensuite) ; le garder ne gêne pas.

## Vérifié pour cette version

- Tests unitaires et d'intégration (PostgreSQL, Samba AD réel), `golangci-lint`, `svelte-check`.
- Sur un contrôleur Samba AD réel : `require_membership_of` (refus d'un compte ordinaire, accès d'un
  membre de Domain Admins), `template shell` et création du dossier personnel par `pam_mkhomedir`.

## Limites connues

Celles de la 0.1.0. La politique de mots de passe du domaine (durée de validité, complexité) ne se règle
pas encore dans la console (« Politiques › Mots de passe », phase 5) :
`samba-tool domain passwordsettings show|set` en attendant.
