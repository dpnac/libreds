# LibreDS 0.17.0 — notes de version

**Sites et réplication** : sites Active Directory, sous-réseaux, liens de site, placement des contrôleurs,
état de la réplication, réplication forcée et transfert des rôles FSMO depuis la console. Sans migration.
Documentation : [sites.md](sites.md).

## Console

- Nouvelle page **Infrastructure › Sites et réplication** :
  - cartes **Topologie** (sites, liens, KCC), **SYSVOL** (source, dernière copie de chaque réplica) et
    **Rôles FSMO** (détenteur, rôles, bouton **Transférer vers …** confirmé par un code de double
    authentification) ;
  - onglet **Réplication · N en erreur** : source, destination, partitions, dernière réplication, état et
    bouton **Forcer la réplication** ;
  - onglet **Sites et sous-réseaux** : création, renommage et suppression des sites, sous-réseaux IPv4 /
    IPv6, liens de site (sites, coût, intervalle), **Changer de site** pour chaque contrôleur.
- **Contrôleurs de domaine** : « rôles FSMO » suit le détenteur réel ; tâches « Réplication forcée » et
  « Transfert des rôles FSMO » dans l'historique.
- Supervision : messages d'erreur des champs de l'export Graylog affichés en rouge.

## Correction : SSSD redémarré chaque minute (Debian 13)

- SSSD 2.10, livré avec Debian 13, tourne sous l'utilisateur `sssd` : à chaque démarrage, son unité
  systemd ajoute la lecture par le groupe à `/etc/sssd` (`chown -R root:sssd`, `chmod -R g+r`).
  `sssd.conf` passait ainsi en `0640` ; l'agent, qui attendait `0600`, le réécrivait à l'identique et
  redémarrait SSSD, qui remettait `0640` : une boucle d'un redémarrage par minute.
- L'agent accepte désormais `0600` et `0640` pour `sssd.conf` ; il ne corrige que des droits plus larges
  (lecture par les autres, écriture par le groupe).
- `systemctl enable sssd` n'est plus lancé avant chaque redémarrage, seulement si SSSD n'est pas activé : sous
  Debian, il passe par `systemd-sysv-install`, qui recharge systemd (trois `daemon-reload` par cycle).
- Le journal de l'agent indique chaque fichier géré réécrit avec la raison (création, contenu modifié,
  droits remplacés) et chaque redémarrage de SSSD.

## Garde-fous

- Un site qui contient des contrôleurs ou des sous-réseaux ne peut pas être supprimé.
- Un changement qui couperait un site à contrôleurs des autres (lien supprimé ou modifié, contrôleur
  déplacé) est refusé.
- Transfert FSMO : administrateur avec TOTP seulement (pas de compte de service), jamais de saisie forcée.

## API

- `GET /api/v1/sites` (`system.read`) ; création, modification et suppression des sites, sous-réseaux et
  liens, placement des contrôleurs (`settings.write`), audit `site.*`, `subnet.*`, `site_link.*`,
  `site.move_controller`.
- `POST /api/v1/controllers/{id}/replicate` et `POST /api/v1/controllers/{id}/fsmo` (`settings.write`),
  audit `dc.replicate`, `dc.fsmo_transfer`.

## Mise à jour

```bash
sudo apt update && sudo apt upgrade
```

Mettez aussi à jour `libreds-dc` sur chaque contrôleur : la réplication forcée et le transfert FSMO
demandent le compagnon 0.17.0.
