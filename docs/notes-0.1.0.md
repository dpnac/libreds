# LibreDS 0.1.0 — notes de version

Première version stable : le **socle** et l'**annuaire** (phases 1 et 2 de la feuille de route), les
points d'entrée publics et les mots de passe d'application pour la messagerie. La console affiche les
autres sections (SSO, appareils, politiques…) avec la phase qui les livrera.

## Contenu

**Installation et contrôleurs**
- Paquets `libreds` (console) et `libreds-dc` (compagnon des contrôleurs) pour Debian 13, dépôt APT signé.
- Assistant d'initialisation : organisation, domaine AD et domaine de messagerie, format des
  identifiants, premier administrateur avec TOTP et codes de secours.
- Contrôleur principal créé par LibreDS (Samba AD DC), réplica joint depuis sa propre console, synchronisation
  de SYSVOL, santé et réplication des contrôleurs, Samba limité à l'adresse déclarée.
- Console en HTTPS avec une autorité interne ; console du réplica qui relaie l'API vers le principal.

**Annuaire**
- Utilisateurs (création, modification, déplacement, réinitialisation du mot de passe, déverrouillage,
  départ en un clic, modèles), groupes, unités d'organisation, enregistrements DNS.
- Compte d'annuaire lié pour les administrateurs globaux.

**Administration**
- Rôles délégués (administrateur global, helpdesk, DNS, appareils, lecture seule), journal d'audit
  (qui, quoi, quand, avant/après), supervision, Mon espace.
- Récupération d'accès en ligne de commande : `libreds admin create|reset-password|reset-mfa`.

**Points d'entrée publics**
- Certificats Let's Encrypt par validation DNS-01 pour un nom partagé par plusieurs serveurs :
  PowerDNS, RFC 2136 (BIND, Knot…), OVHcloud, Cloudflare, Gandi ; plusieurs fournisseurs, délégation
  par CNAME ; installation par les compagnons sur chaque contrôleur.

**Mots de passe d'application et messagerie** (nouveau depuis la 0.1.0-rc9)
- Un secret par appareil ou par agent, limité à des usages (IMAP, POP3, SMTP), à des réseaux, avec
  échéance ; affiché une seule fois, stocké haché ; jamais envoyé à Samba.
- Clients d'authentification (jeton `lds_svc_`) et `POST /api/v1/auth/check`.
- Pont `libreds auth-check` pour Dovecot 2.4 (PAM) et 2.3 (checkpassword), Postfix par Dovecot SASL,
  et tout autre service PAM (correspondance service → usage par la clé `services`) :
  voir [messagerie.md](messagerie.md).
- Révocation au départ, à la suppression du compte et, au choix, à la réinitialisation du mot de passe ;
  création pour un compte privilégié réservée aux détenteurs de `admins.write`.

**Documentation**
- [Sauvegarde et restauration](sauvegarde.md), [plan de recette](recette-0.1.0.md), ressources machine
  (README), feuille de route des modules 1 à 10 (CLAUDE.md, maquette).

## Mise à jour depuis une 0.1.0-rc

```sh
sudo apt update && sudo apt upgrade
```

Le paquet sauvegarde la base (`/var/lib/libreds/backups/`) puis applique les migrations `0011`
(points d'entrée) et `0012` (mots de passe d'application). Mettez à jour `libreds-dc` sur chaque
contrôleur. Aucune modification de `/etc/libreds/libreds.yaml` n'est nécessaire. La mise à jour depuis
la 0.1.0-rc9 a été testée avec des données (administrateur, TOTP), ainsi que la restauration d'une
sauvegarde.

Le module NetBird (page « Réseau ») des versions candidates est retiré : LibreDS ne gère pas le réseau
entre sites. Un VPN déjà en place continue de fonctionner ; Samba attend toujours que son adresse soit
présente au démarrage.

## Vérifié pour cette version

- Tests unitaires et d'intégration (PostgreSQL, Samba AD réel), analyse statique (`golangci-lint`),
  vérification de la console (`svelte-check`).
- Revue de sécurité des mots de passe d'application et de `/auth/check`, corrections incluses.
- Bout en bout réel : console LibreDS + contrôleur Samba AD + Dovecot 2.4 (PAM) et Dovecot 2.3
  (checkpassword) ; connexion IMAP avec un mot de passe d'application et avec le mot de passe de
  l'annuaire, refus des mauvais usages, des alias sous PAM, révocation, limitation de débit, départ.
- Mise à jour depuis la 0.1.0-rc9 et restauration d'une sauvegarde.

## Limites connues

- Systèmes pris en charge : **Debian 13** (paquets et dépôt APT). Debian 12 n'est ni testée ni publiée
  dans le dépôt (voir le README).
- Pas encore de SSO (Hydra), d'agent de poste, de politiques, de RADIUS ni d'autorité SSH : phases 3 à 6.
- Liste globale des mots de passe d'application : les entrées d'un compte supprimé hors de LibreDS
  restent visibles jusqu'à leur révocation.
