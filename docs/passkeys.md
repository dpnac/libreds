# Passkeys et passe d'accès temporaire

LibreDS 0.22.0 ajoute deux façons de se connecter au SSO et à Mon espace sans mot de passe :

- les **passkeys** (WebAuthn / FIDO2) : une clé enregistrée sur l'ordinateur, le téléphone, un
  gestionnaire de mots de passe ou une clé de sécurité USB/NFC, déverrouillée par empreinte, visage ou
  code PIN ;
- le **passe d'accès temporaire** : un code à usage unique et de durée limitée (1 à 8 h), donné par un
  administrateur, qui sert seulement à enregistrer une passkey ou une application d'authentification
  (arrivée d'une personne, appareil perdu).

Ces deux méthodes concernent les utilisateurs de l'annuaire (SSO, Mon espace). La console
d'administration garde son mot de passe et son TOTP.

## Activation

Page **SSO & applications › Réglages** : case **Passkeys** (cochée par défaut).

Une passkey est liée au **nom d'hôte de l'émetteur du SSO** (par exemple `sso.entreprise.fr`) : elle ne
fonctionne qu'à cette adresse. Depuis une autre adresse (adresse IP, nom de la console), la page de
connexion et Mon espace indiquent où aller. Changer d'émetteur rend les passkeys existantes inutilisables
(elles restent listées, marquées « autre adresse ») : les utilisateurs en enregistrent de nouvelles.

## Pour les utilisateurs

- **Ajouter une passkey** : Mon espace › Passkeys › Ajouter une passkey, puis un nom (« Ordinateur
  portable », « Téléphone »). Si la session a été ouverte par mot de passe et que le compte a une
  application d'authentification, un de ses codes est demandé d'abord.
- **Se connecter** : bouton **Se connecter avec une passkey** sur la page de connexion, sans saisir
  d'identifiant. La passkey vaut mot de passe **et** double authentification (la vérification de
  l'utilisateur par l'appareil est exigée).
- **Second facteur** : après le mot de passe, **Utiliser ma passkey** remplace le code TOTP.
- **Double authentification obligatoire** : à la première connexion, la passkey est proposée avant
  l'application d'authentification.
- Mot de passe temporaire : une connexion par passkey seule ne demande pas de le changer (la personne
  peut ne pas le connaître) ; mot de passe puis passkey, si.
- Renommer, retirer : Mon espace › Passkeys. 10 passkeys au plus par compte.

Une passkey « synchronisée » est copiée entre les appareils d'un même compte (iCloud, Google, gestionnaire
de mots de passe) : pratique, mais elle suit ce compte. Une clé de sécurité ou une passkey d'appareil ne
quitte pas l'appareil.

## Passe d'accès temporaire

Fiche d'un utilisateur › **Créer un passe d'accès** (permission `users.mfa`) : durée de 1 à 8 heures,
début immédiat ou à une date (jour d'arrivée, 30 jours au plus). Le code (`XXXX-XXXX-XXXX-XXXX`) est
affiché **une seule fois** et conservé haché ; un nouveau passe remplace le précédent.

La personne ouvre la page de connexion du SSO, choisit **J'ai un passe d'accès temporaire**, saisit son
identifiant et le code. La session ouverte (étape `setup`, une heure au plus et pas au-delà du passe) ne
donne accès ni aux applications ni à Mon espace : seulement à l'enregistrement d'une passkey ou d'une
application d'authentification (qui remplace l'ancienne sans demander de code, et lève le verrouillage
du second facteur). La personne se connecte ensuite avec ce qu'elle vient de configurer.

Règles :

- usage unique ; 5 codes faux retirent le passe (audit `user.tap.revoke`, raison `too_many_codes`) ;
  les essais comptent aussi dans la limitation par compte et par adresse ;
- refusé pour un compte désactivé ou expiré, un compte intégré, un compte de service ou une boîte
  partagée (`409 tap_refused`) ; pour un compte privilégié (administrateur lié, groupes
  d'administration), il faut `admins.write` ;
- l'accès conditionnel s'applique (blocage, carte à puce exigée) ;
- le passe compte comme méthode forte (comme une carte à puce).

Le cycle de vie (arrivées planifiées, module 4) pourra créer ce passe automatiquement le jour d'arrivée.

## Administration

- **Fiche utilisateur** : passkeys du compte (retrait d'une passkey perdue, `users.mfa`), passe d'accès
  (création, retrait).
- **Vue MFA** : nombre de passkeys par compte ; une passkey compte comme second facteur (aussi dans le
  score de sécurité).
- **Journal des connexions** : méthodes `passkey` et `tap` ; refus `passkey_failed`, `passkey_cloned`
  (compteur de signature revenu en arrière : clé copiée), `invalid_tap`, `tap_not_started`.
- **Audit** : `user.passkey.add|rename|delete`, `user.tap.create|revoke`.
- **RGPD** : l'export d'un compte contient ses passkeys (sans la clé publique) ; l'effacement les
  supprime avec le passe d'accès.

## API

| Route | Accès |
|---|---|
| `POST /sign-in/passkey/options`, `POST /sign-in/passkey` | public, limité |
| `POST /sign-in/temporary-access-pass` | public, limité |
| `POST /sign-in/mfa/passkey/options`, `POST /sign-in/mfa/passkey` | session à l'étape `mfa` |
| `POST /sign-in/passkeys/options`, `POST /sign-in/passkeys` | étapes `enroll`, `setup`, `full` |
| `GET /account/passkeys`, `PATCH`/`DELETE /account/passkeys/{id}` | étape `full` |
| `GET /users/{id}/passkeys`, `GET /users/{id}/temporary-access-pass` | `users.read` |
| `DELETE /users/{id}/passkeys/{pid}`, `POST`/`DELETE /users/{id}/temporary-access-pass` | `users.mfa` |

Les options sont celles de `navigator.credentials.create|get` (JSON WebAuthn, valeurs binaires en
base64url) avec un identifiant de cérémonie (5 minutes, usage unique) à renvoyer avec la réponse.
Attestation non demandée ; l'AAGUID annoncé par l'appareil est gardé à titre indicatif.
