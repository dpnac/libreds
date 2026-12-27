# Applications SAML 2.0

LibreDS est aussi **fournisseur d'identité SAML 2.0** pour les applications qui ne connaissent pas
OpenID Connect (logiciels métier, outils hébergés, équipements). Les utilisateurs s'y connectent avec
le même compte, la même double authentification et la même session que pour les applications
OpenID Connect ([sso.md](sso.md)) ; les règles d'[accès conditionnel](acces-conditionnel.md) et les
groupes autorisés s'appliquent de la même façon.

Le SAML est servi par LibreDS lui-même (pas par Hydra), sur le serveur de la console principale, à
l'adresse de l'émetteur du SSO. Rien de plus à installer.

## Ce que LibreDS prend en charge

| | |
|---|---|
| Connexion lancée par l'application (SP-initiated) | liaisons HTTP-Redirect et HTTP-POST |
| Connexion lancée depuis Mon espace (IdP-initiated) | vers la première adresse de retour, sans RelayState |
| Réponse | HTTP-POST, signée en RSA-SHA256 (réponse et assertion, ou l'une des deux) |
| Chiffrement de l'assertion | si l'application le demande (certificat RSA) |
| Demandes signées | vérifiées si l'application les signe ; exigées si la case est cochée |
| Déconnexion unique (SLO) | dans les deux sens, pour les applications qui la déclarent |
| ForceAuthn, IsPassive | oui (IsPassive sans session : erreur `NoPassive` rendue à l'application) |
| SHA-1 | refusé |

Pas de liaison Artifact ni SOAP, pas de demande qui désigne d'avance l'utilisateur (`Subject`).

## Informations à donner à l'application

Page **SSO & applications**, cadre **Authentification unique**, volet **Fournisseur d'identité SAML** :

| | Adresse |
|---|---|
| Métadonnées | `https://sso.entreprise.fr/saml/metadata` |
| Entity ID (émetteur) | `https://sso.entreprise.fr/saml/metadata` |
| Connexion (SSO) | `https://sso.entreprise.fr/saml/sso` |
| Déconnexion (SLO) | `https://sso.entreprise.fr/saml/slo` |
| Certificat de signature | bouton **Télécharger** (empreinte SHA-256 affichée) |

L'adresse des métadonnées suffit à la plupart des applications. Le certificat (RSA 3072, valable
10 ans) est créé à la première consultation et gardé chiffré par la clé maîtresse : il est compris
dans les sauvegardes de LibreDS.

L'émetteur doit être déclaré comme pour OpenID Connect (point d'entrée « SSO seulement ») : les
chemins `/saml/…` y sont servis.

## Déclarer une application

**+ Nouvelle application**, type **Application SAML 2.0**.

1. **Métadonnées de l'application** (facultatif) : collez le XML ou choisissez le fichier ;
   **Lire** remplit l'Entity ID, les adresses de retour (HTTP-POST, celle par défaut d'abord), le
   service de déconnexion et le certificat. Vérifiez-les avant de créer. Le XML n'est pas envoyé
   au serveur.
2. **Entity ID** : identifiant de l'application (unique).
3. **Identifiant envoyé (NameID)** :
   - **Adresse e-mail** (par défaut) ;
   - **Identifiant permanent** : GUID du compte, qui ne change pas si la personne est renommée ;
   - **Identifiant de connexion** ou **UPN**.
   Un compte sans la valeur demandée (pas d'adresse e-mail, par exemple) ne peut pas se connecter à
   l'application : il voit un message qui l'invite à contacter son administrateur.
4. **Noms des attributs** : noms courts (`uid`, `mail`, `givenName`, `sn`, `displayName`, `upn`,
   `groups`), OID (`urn:oid:…`, avec nom lisible) ou revendications Microsoft
   (`http://schemas.xmlsoap.org/ws/2005/05/identity/claims/…`), selon ce que l'application attend.
5. **Certificat de l'application** : nécessaire pour la déconnexion unique (ses messages sont
   signés), pour exiger des demandes signées et pour chiffrer les assertions.
6. **Service de déconnexion (SLO)** et sa liaison (HTTP-Redirect ou HTTP-POST).
7. **Signature** : réponse et assertion (par défaut), assertion seulement ou réponse seulement.
8. **Adresses de retour (ACS)** : une par ligne, en HTTP-POST.

Ensuite, comme pour les applications OpenID Connect : application active, adresse d'accueil (lien
« Ouvrir » de Mon espace ; vide, le lien lance la connexion depuis LibreDS), groupes autorisés,
groupes envoyés (attribut `groups` : jamais, toujours, ou seulement les groupes autorisés).

## Connexion

1. L'application envoie le navigateur sur `/saml/sso`. LibreDS vérifie la demande (application
   déclarée et active, adresse de retour connue, signature, date), la garde 15 minutes et envoie le
   navigateur sur la page de connexion, qui affiche « pour accéder à … ».
2. Avec une session déjà ouverte, la réponse part aussitôt.
3. LibreDS contrôle les groupes autorisés et l'accès conditionnel (double authentification, carte à
   puce ou refus), puis renvoie l'assertion signée à l'application par un formulaire posté
   automatiquement.

Chaque connexion, acceptée ou refusée, apparaît dans le **journal des connexions** (`sso.app_access`).
La réponse n'est remise qu'une fois, et seulement au navigateur dont la session l'a obtenue.

## Déconnexion unique

- **Depuis l'application** : elle envoie une demande signée à `/saml/slo`. La session LibreDS
  correspondante se ferme (audit `sso.saml_logout`), puis LibreDS déconnecte les autres
  applications SAML de cette session qui ont un service de déconnexion, avant de répondre à
  l'application.
- **Depuis LibreDS** (bouton **Se déconnecter** de Mon espace, ou déconnexion d'une application
  OpenID Connect) : le navigateur passe par chaque application SAML de la session qui a un service de
  déconnexion, puis revient à la page de connexion (ou à l'application OpenID Connect).

Les applications sans service de déconnexion gardent leur propre session jusqu'à son expiration.

## Dépannage

| Symptôme | Cause probable |
|---|---|
| « La demande de connexion de l'application n'est pas valide » | Entity ID inconnu ou application désactivée, adresse de retour absente de la liste, demande non signée alors qu'elle est exigée, horloge de l'application décalée de plus de 90 s, signature SHA-1. Le journal de LibreDS indique `saml: request refused` et la raison. |
| L'application refuse la réponse | Entity ID, certificat ou adresse attendus par l'application différents de ceux de LibreDS ; vérifiez la signature attendue (réponse, assertion). |
| « Votre compte n'a pas l'information… » | Le compte n'a pas d'adresse e-mail (ou d'UPN) alors que c'est le NameID choisi. |
| La déconnexion ne ferme pas l'application | L'application n'a pas de service de déconnexion déclaré, ou pas de certificat. |

## API

- `GET /api/v1/sso/saml` (`sso.read`) : adresses et certificat du fournisseur d'identité.
- `POST|PATCH /api/v1/sso/clients` avec `kind: "saml"` et l'objet `saml` (`sso.write`, audit
  `sso.client.*`).
- `GET|POST /api/v1/sign-in/saml` : utilisées par la page de connexion.
