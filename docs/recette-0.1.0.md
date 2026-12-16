# Recette 0.1.0 — tests en conditions réelles

Valable pour la 0.1.1 ; les lignes marquées (0.1.1) portent sur ses corrections.

Liste à dérouler sur l'infrastructure cible avant la mise en service. Chaque ligne donne l'action et
le résultat attendu ; notez l'écart (capture, `journalctl`) si le résultat diffère. Les noms
ci-dessous sont des exemples : `dc1` (principal) et `dc2` (réplica), domaine AD `entreprise.lan`,
domaine de messagerie `entreprise.fr`.

## 0. Prérequis

- [ ] Deux machines virtuelles **Debian 13**, aux ressources du README (2 vCPU, 4 Go de RAM, SSD),
      heure synchronisée, nom d'hôte court défini (`hostnamectl`).
- [ ] Une adresse privée par contrôleur (réseau local ou VPN), joignable entre eux sans filtrage
      sur : 53, 88, 135, 139, 389, 445, 464, 636, 873 (SYSVOL), 3268-3269, 49152-65535 (TCP, et UDP
      pour 53, 88, 123, 464), 443 (console).
- [ ] Depuis les postes d'administration : 443 vers la console principale (et celle du réplica).
- [ ] Dépôt APT LibreDS configuré sur les deux machines (canal `stable`).

## 1. Console et assistant (dc1)

- [ ] `sudo apt install libreds libreds-dc` : le message final indique `sudo libreds setup-token`.
- [ ] `https://dc1` : certificat de l'autorité interne (`/var/lib/libreds/tls/ca.crt`), importable
      dans le navigateur.
- [ ] Assistant : organisation, domaines, format d'identifiants, premier administrateur, TOTP,
      codes de secours notés. → tableau de bord.
- [ ] Déconnexion puis reconnexion avec TOTP ; un code de secours fonctionne une seule fois.

## 2. Contrôleur principal

- [ ] Page Contrôleurs de domaine : « Créer le domaine » → état **actif** en quelques minutes.
- [ ] Santé : Samba actif, rôles FSMO sur dc1, Samba à l'écoute sur l'adresse déclarée seulement
      (`sudo ss -lntp | grep -E ':(53|88|389|445|636) '` : processus `ldap[master]`, `kdc[master]`,
      `dns[master]`, `smbd`).
- [ ] Sur dc1 : `kinit administrator@ENTREPRISE.LAN` puis `klist` ; `host -t SRV _ldap._tcp.entreprise.lan`
      répond ; `host debian.org` aussi (noms extérieurs transmis par Samba, `dns forwarder`).
- [ ] Avec systemd-resolved (`resolvectl status`) : le domaine `~entreprise.lan` est routé vers Samba
      (`/etc/systemd/resolved.conf.d/libreds-dc.conf`) ; `sudo samba-tool user show Administrator`
      indique `userAccountControl: 66048` (mot de passe sans échéance, 0.1.1).
- [ ] SSH sur dc1 avec un compte membre de Domain Admins (`ENTREPRISE\identifiant` ou
      `identifiant@entreprise.lan`) : shell ouvert dans `/home/ENTREPRISE/identifiant` ; refus pour un
      compte ordinaire du domaine (0.1.1).

## 3. Réplica (dc2)

- [ ] `sudo apt install libreds libreds-dc`, console `https://dc2` → « Rejoindre un domaine existant ».
- [ ] L'empreinte affichée est la même que sur la page Contrôleurs de domaine de dc1.
- [ ] Identifiant, mot de passe et code TOTP d'un administrateur → dc2 s'installe seul, état actif.
- [ ] Réplication sans erreur dans la santé des deux contrôleurs ; SYSVOL synchronisé.
- [ ] La console de dc2 montre les mêmes données que dc1 (elle relaie l'API).

## 4. Annuaire

- [ ] Créer une OU, un groupe, un utilisateur (adresse `prenom.nom@entreprise.fr` proposée).
- [ ] L'utilisateur apparaît sur dc2 : `sudo samba-tool user show <identifiant>` sur dc2.
- [ ] `kinit <identifiant>@ENTREPRISE.LAN` avec le mot de passe initial → changement demandé si
      « doit changer » est coché.
- [ ] Réinitialisation du mot de passe, déverrouillage, déplacement d'OU, ajout à un groupe.
- [ ] Départ en un clic (désactiver, retirer des groupes) : compte désactivé, plus membre d'aucun
      groupe ; `kinit` refusé.
- [ ] Enregistrement DNS A créé dans la console → `host <nom>.entreprise.lan <ip dc2>` répond.
- [ ] Chaque action figure dans le journal d'audit (avant/après, auteur).

## 5. Rôles délégués

- [ ] Créer un administrateur au rôle Helpdesk : il réinitialise un mot de passe, mais ne peut ni
      créer d'administrateur ni créer un mot de passe d'application pour un membre de
      « Domain Admins » (refus « privilege_escalation »).
- [ ] Un administrateur en lecture seule consulte tout, et toute modification lui est refusée.

## 6. Points d'entrée (facultatif)

- [ ] Ajouter le fournisseur DNS de la zone publique (identifiants d'API à droits limités à la zone).
- [ ] Créer le point d'entrée `portail.entreprise.fr` → certificat Let's Encrypt émis, installé sur
      dc1 et dc2 (`/var/lib/libreds/tls/public/`) ; le navigateur l'accepte sans avertissement.

## 7. Messagerie (si un serveur Dovecot est concerné)

Suivre [messagerie.md](messagerie.md) sur le serveur de messagerie, puis :

- [ ] Console : client d'authentification « Serveur de messagerie » (usages IMAP, SMTP) ; jeton dans
      `/etc/libreds/auth-check.token` (0640, groupe dovecot).
- [ ] Utilisateur : mot de passe d'application « Téléphone » (IMAP, SMTP), affiché une seule fois.
- [ ] `sudo doveadm auth test -x service=imap <adresse>` avec ce mot de passe → succès ;
      avec un mot de passe faux → échec, raison dans le journal (`journalctl -t libreds-auth-check`
      sous PAM, journal Dovecot sous checkpassword).
- [ ] Client de messagerie réel en IMAP + SMTP (submission) avec le mot de passe d'application.
- [ ] Mot de passe d'application limité à IMAP → l'envoi SMTP est refusé.
- [ ] Révocation dans la console → refus à la connexion suivante.
- [ ] Mots de passe d'annuaire faux en série depuis la même adresse : après cinq, échec temporaire
      (même avec le bon mot de passe, une tentative par minute) ; le mot de passe d'application
      fonctionne toujours.
- [ ] Départ en un clic avec « révoquer les mots de passe d'application » → plus aucun accès.
- [ ] Aucune ligne de journal (Dovecot, console) ne contient un mot de passe.

## 8. Pannes

- [ ] Arrêt de dc1 (`sudo systemctl stop samba-ad-dc libreds`) : `kinit <identifiant>` sur dc2 réussit
      (dc2 répond seul ; sinon vérifier que `/etc/resolv.conf` de dc2 le désigne) ; la console de dc2
      affiche « serveur principal injoignable ». Redémarrage de dc1 → retour à la normale, réplication
      sans erreur.
- [ ] Redémarrage complet des deux machines : services revenus seuls, santé verte.

## 9. Sauvegarde, restauration, mise à jour

- [ ] Installer la sauvegarde quotidienne de [sauvegarde.md](sauvegarde.md) ; une exécution produit
      `libreds-*.dump` et `libreds-fichiers-*.tar.gz`.
- [ ] Restaurer sur une machine de test (Debian 13, `apt install libreds`) : connexion avec TOTP.
- [ ] Mise à jour ultérieure (`apt upgrade`) : sauvegarde automatique dans
      `/var/lib/libreds/backups/`, service redémarré, données intactes.

## 10. Récupération d'accès

- [ ] `sudo libreds admin reset-mfa -username <admin>` → nouvelle inscription TOTP à la connexion.
- [ ] `sudo libreds admin create -username secours` crée un administrateur global avec un mot de
      passe à usage unique (à supprimer ensuite).

## Mise en service

- [ ] Codes de secours et sauvegardes hors des serveurs ; CA interne distribuée aux postes
      d'administration ; journal systemd plafonné (`SystemMaxUse=1G`).
