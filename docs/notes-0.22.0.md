# LibreDS 0.22.0 — notes de version

**Passkeys et passe d'accès temporaire** (module 6) : connexion au SSO et à Mon espace sans mot de
passe, et première configuration de la double authentification sans mot de passe. Migration `0056`.
Documentation : [passkeys.md](passkeys.md).

## Console

- **Page de connexion** : bouton **Se connecter avec une passkey** ; **Utiliser ma passkey** comme second
  facteur ; lien **J'ai un passe d'accès temporaire** ; à la première configuration de la double
  authentification, la passkey est proposée avant l'application.
- **Mon espace** : section **Passkeys** (ajouter, renommer, retirer).
- **Utilisateurs** : passkeys du compte (retrait) et passe d'accès temporaire (1 à 8 h, début différé
  possible, code affiché une fois).
- **SSO & applications › Réglages** : case **Passkeys**.
- **Vue MFA**, **journal des connexions**, **score de sécurité** : les passkeys comptent comme second
  facteur ; nouvelles méthodes et raisons de refus.

## Serveur

- `internal/sso/passkeys.go` (bibliothèque `go-webauthn`, BSD-3) : identifiant de la partie de confiance =
  nom d'hôte de l'émetteur, seule origine acceptée ; clé découvrable et vérification de l'utilisateur
  exigées ; compteur de signature contrôlé ; cérémonies gardées 5 minutes en base, usage unique.
- `internal/sso/tap.go` : code de 16 caractères haché (SHA-256 lié au compte), usage unique, 5 essais,
  étape de session `setup`.
- Une connexion par mot de passe puis passkey demande toujours de changer un mot de passe temporaire ;
  une connexion par passkey seule, non.
- La confirmation d'une application d'authentification remet à zéro le compteur de codes faux et le
  verrouillage du second facteur.

## Mise à jour

Migration `0056` (réglage `sso_settings.passkeys`, tables `user_passkeys`, `webauthn_ceremonies`,
`temporary_access_passes`, étape `setup` des sessions), appliquée par le paquet. Les passkeys sont
activées par défaut ; elles ne fonctionnent qu'à l'adresse de l'émetteur du SSO.
