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
