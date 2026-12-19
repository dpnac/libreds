# LibreDS 0.9.1 — notes de version

La page **Envoi d'e-mails** (Infrastructure), jusqu'ici grisée, est disponible : le serveur SMTP par lequel
LibreDS enverra ses messages, et un correctif de la commande d'inscription des serveurs ouverte depuis un nom
public. Migration `0039` (table `smtp_settings`).

## Envoi d'e-mails

- **Serveur** (nom ou adresse IP), **port** et **sécurité** : STARTTLS (587), TLS implicite (465) ou aucune
  (25, déconseillé). Changer la sécurité propose le port habituel.
- **Utilisateur** et **mot de passe** (par exemple un mot de passe d'application du fournisseur de
  messagerie) ; sans utilisateur, le serveur est utilisé comme relais sans authentification.
- **Expéditeur** (adresse seule) et **nom de l'expéditeur** facultatif.
- **Envoyer un test** à une adresse (par défaut celle de l'administrateur connecté) : le message indique le
  serveur, le port, la sécurité, l'expéditeur, l'auteur et l'heure du test.
- **État** en tête de page : *Opérationnel* (dernier envoi accepté), *En échec* (avec la réponse du serveur),
  *Non vérifié* (réglages modifiés depuis le dernier envoi) ou *Non configuré*.

Sécurité :

- le mot de passe est chiffré avec la clé maîtresse de LibreDS, jamais renvoyé par l'API, jamais affiché ni
  écrit dans le journal d'audit ; le champ vide le conserve, « Retirer le mot de passe enregistré » l'efface ;
- avec STARTTLS ou TLS implicite, le certificat du serveur est vérifié (autorités reconnues par le système,
  TLS 1.2 au moins) ; en STARTTLS, un serveur qui ne propose pas STARTTLS est refusé ;
- sans chiffrement, aucun mot de passe n'est envoyé, sauf à un relais sur la machine elle-même
  (`localhost`, `127.0.0.1`, `::1`) ;
- les tests sont limités en débit et tracés.

Dans cette version, LibreDS n'envoie que l'e-mail de test : le mot de passe oublié, les mots de passe
temporaires et les alertes arrivent dans les versions suivantes et utiliseront ce serveur.

La page demande la permission `system.read` ; modifier les réglages et envoyer un test, `settings.write`
(administrateur global).

## API

- `GET /api/v1/smtp` (`system.read`) : réglages et état (`status` : `unverified` | `ok` | `failed`,
  `last_error`, `checked_at`), `password_set` à la place du mot de passe.
- `PUT /api/v1/smtp` (`settings.write`) : champs omis conservés ; `password` vide retire le mot de passe ;
  `host` vide coupe l'envoi. Codes d'erreur des champs : `invalid`, `required`, `too_long`,
  `auth_requires_tls`.
- `POST /api/v1/smtp/test` (`settings.write`) `{"to": "…"}` : `409 smtp_not_configured`, ou `502`
  `smtp_unreachable`, `smtp_tls`, `smtp_auth`, `smtp_rejected`, `smtp_failed` (réponse du serveur dans
  `details.message`).

Audit : `smtp.settings` (avant/après, sans le mot de passe) et `smtp.test` (destinataire, code d'erreur).

## Correctif : inscription d'un serveur depuis un nom public

Console ouverte par un point d'entrée Let's Encrypt (par exemple `https://portail.example.test`) : la commande
`libreds-agent join` proposée par la page Ordinateurs ajoutait `--ca-sha256`. Avec cette option, l'agent demande
le certificat interne de la console, qui ne porte pas ce nom public : l'inscription échouait avec
`x509: certificate is valid for …, not portail.example.test`.

- La console n'ajoute plus `--ca-sha256` (commandes Linux et Windows) quand elle est ouverte par un nom que son
  certificat interne ne couvre pas et qui a un certificat Let's Encrypt valide (hors environnement de test) :
  l'agent vérifie alors le certificat public avec les autorités du système. Pour un nom couvert par le
  certificat interne, rien ne change.
- `libreds-agent join` et `libreds-dc enroll` avec `--ca-sha256` expliquent l'erreur : le nom demandé, les noms
  du certificat interne, et les deux solutions (sans `--ca-sha256` pour un nom public, ou l'un de ces noms dans
  `--url`).

Un serveur déjà concerné s'inscrit avec la commande proposée par la console après la mise à jour, ou dès
maintenant en retirant `--ca-sha256` de la commande.

## Mise à jour

```bash
sudo apt update && sudo apt install libreds
```

Les contrôleurs n'ont pas besoin d'être mis à jour.
