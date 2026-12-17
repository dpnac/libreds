# LibreDS 0.7.2 — notes de version

Version de sécurité. Elle corrige les points prioritaires d'un audit du code et des dépendances. Mise à jour
recommandée sur tous les contrôleurs.

## Corrections de sécurité

- **RADIUS / 802.1X** : EAP-MSCHAPv2 proposé hors du tunnel PEAP était accepté sans appliquer les politiques
  (groupes, VLAN) ni écrire au journal. MSCHAPv2 n'est désormais accepté qu'à l'intérieur du tunnel PEAP. Les
  contrôleurs réécrivent leur configuration FreeRADIUS à la synchronisation suivante, sans action. Le test réel
  vérifie ce refus.
- **Comptes de service** : un administrateur ne peut plus créer, modifier, renouveler le secret ni supprimer un
  compte de service qui porte une permission qu'il n'a pas lui-même (`403 privilege_escalation`).
- **Comptes privilégiés** : réinitialiser le mot de passe, déverrouiller ou réinitialiser la MFA d'un compte
  intégré (`Administrator`…), d'un compte lié à un administrateur de la console ou d'un membre d'un groupe
  d'administration (Domain Admins, Administrators… groupes imbriqués compris) exige la permission
  `admins.write`. Le rôle Helpdesk garde ces actions pour les autres comptes.
- **Sessions SSO** : désactiver ou supprimer un compte, ou réinitialiser son mot de passe depuis la console,
  ferme ses sessions SSO, ses sessions Hydra et les jetons de ses applications. Un compte désactivé ou expiré
  (y compris directement dans l'AD) ne peut plus utiliser Mon espace ni obtenir de certificat SSH.
- **Go 1.26.12** : les binaires sont compilés avec Go 1.26.12, qui corrige 39 vulnérabilités de la bibliothèque
  standard atteintes par le code de 0.7.1 (net/http, crypto/x509, crypto/tls, net/url…). `govulncheck` : aucune
  vulnérabilité.

## Mise à jour

Sur le contrôleur principal, puis sur le réplica, puis sur les serveurs et ordinateurs (agents) :

```sh
sudo apt update && sudo apt upgrade
```

Aucune migration. Un administrateur délégué qui gérait des comptes de service ou des comptes privilégiés peut
désormais recevoir « Ce compte ou ce rôle dispose de droits que vous n'avez pas » : c'est voulu.
