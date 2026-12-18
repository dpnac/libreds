# LibreDS 0.8.0 — notes de version

## Cartes à puce (PIV) et PKINIT

Ouverture de session **Windows** et **Linux** avec une clé PIV (YubiKey 5, Nitrokey 3, Token2 PIV, cartes
PIV) et son code PIN. Guide complet : [cartes-a-puce.md](cartes-a-puce.md).

- **Autorité intégrée** dédiée aux cartes (RSA 3072, clé scellée avec la clé maîtresse), publiée dans
  l'annuaire (racine, NTAuth, AIA, CDP). Certificats de connexion avec l'UPN et l'extension SID (liaison
  forte de Windows), validité réglable de 30 à 1 095 jours.
- **Contrôleurs** : le compagnon crée la clé du KDC, reçoit son certificat KDC et active PKINIT dans le KDC
  de Samba ; la liste de révocation est remplacée à chaud.
- **Ordinateurs Windows** : l'agent ajoute l'autorité aux magasins Racine et NTAuth.
- **Serveurs et postes Linux** : l'agent configure SSSD (`p11_child`, autorité et liste de révocation,
  correspondance par UPN) et PAM (`pam-auth-update` ou `authselect with-smartcard`).
- **Enrôlement** avec `libreds-cli smartcard enroll` (Linux et Windows, PC/SC sans OpenSC) et un code à
  usage unique créé dans **Mon espace** (double authentification redemandée) ou par un administrateur sur la
  fiche de l'utilisateur. La paire de clés est générée sur la carte ; le code PIN est choisi sur le poste et
  n'est jamais transmis ; le PUK et la clé de gestion sont remplacés par des valeurs aléatoires scellées par
  la console, jamais affichées.
- **Cycle de vie** : renouvellement (nouvelle clé, même PIN), suspension et rétablissement, révocation
  (perte, retrait, départ) ; déclaration de perte par l'utilisateur dans Mon espace. Désactiver un compte
  suspend ses cartes ; le supprimer les révoque. Liste de révocation publiée dans la minute, refaite chaque
  jour, valable 7 jours.
- Console : page **Cartes à puce** (Authentification), section **Cartes à puce** de la fiche utilisateur et
  de Mon espace. Permissions `smartcards.read` et `smartcards.write`, données au rôle Helpdesk (et
  `smartcards.read` au rôle Lecture seule).

Prévu en 0.8.x : déblocage du PIN en libre-service, fichier `.p12`, connexion SSO par certificat, S/MIME,
VPN / 802.1X par certificat.

## Mise à jour

1. Sur le contrôleur principal, puis sur le réplica :

   ```sh
   sudo apt update && sudo apt upgrade
   ```

   Migration `0034` (tables `smartcard_settings`, `smartcards`, `smartcard_enrollments`,
   `smartcard_revoked`, `smartcard_kdc`), sauvegarde automatique avant migration. Les cartes à puce sont
   **désactivées par défaut**.

2. Agents 0.8.0 pour l'ouverture de session par carte :
   - serveurs et postes Linux : `sudo apt update && sudo apt upgrade`, puis `sudo apt install pcscd
     opensc-pkcs11` sur les postes où l'on branche des cartes ;
   - ordinateurs Windows : réinstaller le MSI servi par la console (voir
     [ordinateurs-windows.md](ordinateurs-windows.md#mettre-à-jour-lagent)).

3. Activer les cartes à puce sur la page **Cartes à puce**, attendre que les deux contrôleurs soient
   **À jour**, puis enrôler une première carte.

Postes d'enrôlement Linux : `sudo apt install libreds-cli pcscd`. Sous Debian 13, `pcscd` n'accepte par
polkit que les sessions locales actives : enrôler depuis la session graphique du poste, pas par SSH.
