# LibreDS 0.8.6 — notes de version

## Fichier de certificat .p12 sur clé USB

Pour qui n'a pas de carte à puce, un **fichier de certificat** (`.p12`) sur une clé USB de stockage sert aux
usages secondaires : connexion à l'authentification unique, Wi-Fi / 802.1X / VPN (EAP-TLS) et signature des
e-mails (S/MIME). Il **n'ouvre pas de session** Windows ou Linux. Détails dans
[cartes-a-puce.md](cartes-a-puce.md#fichier-p12-sur-clé-usb-086).

- **Réglage** : page **Cartes à puce**, case **Fichier .p12 sur clé USB** (désactivée par défaut). Moins sûr
  qu'une carte : le fichier peut être copié et son mot de passe essayé sans limite.
- **Création** : un code d'enrôlement (Mon espace : **Enrôler une carte ou un fichier**, ou la fiche de
  l'utilisateur), puis `libreds-cli smartcard enroll --file certificat.p12` dans le dossier de la clé USB. La clé
  RSA 3072 est générée sur le poste ; le fichier (clé, certificat, autorité) est chiffré en AES-256 avec un mot
  de passe de 12 caractères au moins choisi sur place. `--legacy` : 3DES pour les anciens Windows et macOS ;
  `--force` : remplacer un fichier existant (renouvellement).
- **Certificat** : nom affiché et adresse de messagerie du compte, authentification client et protection du
  courrier ; **ni UPN, ni extension SID, ni usage d'ouverture de session** ; un an au plus.
- **Connexion SSO** : le fichier compte pour **un seul facteur** (`amr` `swk`) : le code de l'application
  d'authentification est demandé ensuite (ou son enregistrement si la double authentification est exigée).
  Une carte reste une double authentification à elle seule.
- **EAP-TLS** : les fichiers actifs sont acceptés comme les cartes, avec les politiques de leur compte.
- **Renouvellement** : nouveau fichier, nouvelle clé ; l'ancien cesse aussitôt de fonctionner. **Révocation** :
  Mon espace, **Fichier perdu ou copié**, ou un administrateur. Pas de déblocage de PIN (`409 smartcard_token`).
- **Linux** : la règle SSSD des cartes exige désormais aussi l'usage « ouverture de session par carte à puce »
  (`<EKU>clientAuth,1.3.6.1.4.1.311.20.2.2`), présent dans tous les certificats de carte et absent des
  fichiers : défense de plus, appliquée par l'agent à sa synchronisation.
- **API** : `allow_files` dans `GET|PUT /api/v1/smartcards/settings` et `GET /api/v1/account/smartcards`,
  `kind: file` dans `POST /api/v1/smartcards/enroll/begin`, `card_kind` `file`, refus `403 smartcard_files`.
- Migration `0038` (`smartcard_settings.allow_files`, `smartcards.card_kind` `file`).
- Dépendance : `software.sslmate.com/src/go-pkcs12` (BSD-3-Clause) pour écrire le PKCS#12.

Mise à jour : le serveur `libreds` et `libreds-cli` des postes en 0.8.6 ; `libreds-agent` en 0.8.6 sur les
serveurs Linux pour la règle SSSD renforcée (recommandé). Les contrôleurs n'ont rien de nouveau à appliquer.

Test : parcours complet de `libreds-cli smartcard enroll --file` contre l'API (refus tant que les fichiers ne sont
pas autorisés, mot de passe trop court refusé sans consommer le code, fichier relu et déchiffré, renouvellement
en 3DES, ancien certificat refusé) ; connexion SSO par fichier → étape de double authentification ; fichiers
AES et 3DES relus par OpenSSL ; règle SSSD vérifiée avec `libsss_certmap` (certificat de carte accepté,
certificat de fichier refusé).
