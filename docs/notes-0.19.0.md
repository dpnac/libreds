# LibreDS 0.19.0 — notes de version

**Applications SAML 2.0** : LibreDS devient aussi fournisseur d'identité SAML, pour les applications
qui ne connaissent pas OpenID Connect. Migration `0053`.
Documentation : [sso-saml.md](sso-saml.md).

## Console

- Page **SSO & applications** :
  - nouveau type **Application SAML 2.0** : lecture des métadonnées de l'application (XML collé ou
    fichier), Entity ID, NameID (e-mail, identifiant permanent, identifiant, UPN), noms des attributs
    (courts, OID, revendications Microsoft), certificat, service de déconnexion, signature, demandes
    signées exigées, chiffrement des assertions, adresses de retour ;
  - volet **Fournisseur d'identité SAML** : adresse des métadonnées, Entity ID, adresses de connexion
    et de déconnexion, empreinte et téléchargement du certificat ;
  - colonne Protocole : OIDC ou SAML 2.0.
- Page de connexion : demandes SAML (« pour accéder à … »), mêmes étapes que pour OpenID Connect
  (double authentification, accès conditionnel, nouvelle connexion si l'application l'exige).
- Mon espace : les applications SAML apparaissent dans la liste ; **Ouvrir** lance la connexion
  depuis LibreDS si l'application n'a pas d'adresse d'accueil. **Se déconnecter** déconnecte aussi
  les applications SAML qui ont un service de déconnexion.

## Serveur

- Fournisseur d'identité dans LibreDS (bibliothèque `crewjam/saml`, BSD-2) sur la console principale :
  `/saml/metadata`, `/saml/sso`, `/saml/slo`, `/saml/launch/{id}`, `/saml/continue/{id}`.
- Certificat de signature RSA 3072 créé à la première utilisation, clé scellée par la clé maîtresse.
- Réponses signées en RSA-SHA256, SHA-1 refusé, demandes vérifiées à l'arrivée (signature, date,
  adresse de retour), gardées 15 minutes, réponse remise une seule fois au navigateur de la session.
- Groupes autorisés, comptes de service, accès conditionnel et journal des connexions comme pour
  OpenID Connect.
- Déconnexion unique dans les deux sens ; la déconnexion d'une application OpenID Connect passe aussi
  par les applications SAML de la session.

## API

- `GET /api/v1/sso/saml` (`sso.read`).
- `kind: "saml"` et objet `saml` dans `POST`/`PATCH /api/v1/sso/clients`.
- `GET`/`POST /api/v1/sign-in/saml` (page de connexion) ; `POST /api/v1/sign-in/sign-out` peut
  répondre `200 {redirect_to}` pour déconnecter les applications SAML.

## Mise à jour

Depuis la console : **Administration › Mises à jour**. Ou sur le serveur :

```bash
sudo apt update && sudo apt upgrade
```
