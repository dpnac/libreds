# Élévation temporaire

Un utilisateur demande, depuis **Mon espace**, des droits d'administrateur pour quelques heures sur des
ordinateurs précis ; un approbateur accepte ou refuse, et les droits disparaissent seuls à l'heure dite,
même sur un ordinateur qui ne joint plus la console.

- **Serveurs Linux** : `sudo` vers root (toute commande), avec ou sans mot de passe selon la règle.
- **Ordinateurs Windows** : le compte entre dans le groupe local **Administrateurs**.

Les contrôleurs de domaine ne sont jamais concernés.

Prérequis : `libreds-agent` 0.11.0 sur les ordinateurs (un agent plus ancien ne reçoit pas les
élévations et sa politique ne change pas) et, pour être prévenu par e-mail, un serveur SMTP configuré
(page **Envoi d'e-mails**).

## Règles

Page **Politiques → Élévation temporaire**, onglet **Règles** (permission `policies.write`). Une règle
indique :

- les **groupes autorisés à demander** (groupes de sécurité, membres des groupes imbriqués compris) ;
- les **ordinateurs** : une liste, ou tous les ordinateurs inscrits, y compris ceux inscrits plus tard ;
- la **durée maximale** d'une élévation, de 1 à 8 heures (4 par défaut) ;
- **sudo sans mot de passe** (`NOPASSWD`, Linux seulement) ;
- **active** ou non.

Désactiver ou supprimer une règle retire ses demandes en attente (« Annulée ») et met fin à ses
élévations en cours (« Retirée ») ; l'historique des demandes est gardé. Un ordinateur supprimé est retiré
des règles qui le nomment.

## Demander

Dans **Mon espace**, section **Élévation temporaire** (affichée seulement si une règle vise l'un des groupes
du compte) : choisir le droit, la durée (au plus celle de la règle) et un motif, lu par l'approbateur et
gardé dans le journal. Une seule demande en attente ou en cours par règle et par compte ; la demande peut
être retirée tant qu'elle attend, et une élévation peut être terminée avant son terme.

La durée court **à partir de l'approbation**. Une demande sans réponse sous 24 heures expire.

Seuls les identifiants faits de lettres minuscules, chiffres, `.`, `_` et `-` (sans `-` au début) sont
acceptés : ce sont les seuls que `sudo` et Windows reçoivent ici sans ambiguïté.

## Approuver

Onglet **Demandes** de la même page : la pastille indique les demandes en attente ; le filtre montre
aussi les demandes refusées, expirées, retirées ou annulées. Il faut la permission
**`elevation.approve`** (« Approuver les élévations temporaires »), donnée au rôle intégré
**Administrateur des appareils** et à l'administrateur global ; un rôle personnalisé peut la recevoir. La
lecture des demandes demande `devices.read`.

- **Approuver** : l'élévation commence aussitôt, pour la durée demandée. LibreDS revérifie que le compte est
  actif et toujours membre d'un groupe de la règle.
- **Refuser** ou **Retirer** une élévation en cours, avec un commentaire facultatif envoyé au demandeur.
- Personne n'approuve sa propre demande, y compris un administrateur lié à ce compte de l'annuaire.

Désactiver, faire partir ou supprimer le compte met fin à ses demandes et élévations.

## E-mails

Si un serveur SMTP est configuré :

- chaque nouvelle demande est envoyée aux approbateurs (administrateurs de la console actifs, avec une
  adresse, dont un rôle porte `elevation.approve`, sauf le demandeur) avec un lien vers la page ;
- le demandeur, s'il a une adresse dans l'annuaire, est prévenu de l'approbation (avec l'heure de fin), du
  refus, du retrait ou de l'annulation.

Les envois sont faits en arrière-plan et tracés (`elevation.notify`) ; sans serveur SMTP, rien n'est
envoyé et les demandes fonctionnent quand même.

## Sur les ordinateurs

Les ordinateurs appliquent l'élévation à leur prochaine synchronisation, **une minute au plus**.

**Linux** : l'agent ajoute une ligne par compte à `/etc/sudoers.d/libreds`, validée par `visudo` :

```text
# Temporary elevations approved in LibreDS (end in UTC)
c.martin ALL=(ALL:ALL) NOTAFTER=20261220143000Z ALL
```

(avec le domaine, `c.martin@entreprise.lan`, si les noms courts sont désactivés). L'heure de fin est
vérifiée par `sudo` lui-même : l'élévation cesse à l'heure dite même si l'agent est arrêté. L'agent
retire ensuite la ligne, à la synchronisation suivante ou, si la console ne répond pas, de lui-même.

Avec **sudo-rs** (le `sudo` par défaut des Ubuntu récentes), qui ne connaît pas `NOTAFTER`, l'agent écrit la
ligne sans elle, précédée d'un commentaire `# until <heure de fin>`, et la retire lui-même à l'heure de fin
(dans la minute, même si la console ne répond pas). Si l'agent est arrêté, la ligne reste jusqu'à son
redémarrage.

**Windows** : le compte entre dans le groupe local Administrateurs. Le demandeur doit **fermer puis
rouvrir sa session** pour en profiter (les groupes sont lus à l'ouverture). À la fin, l'agent retire le
compte, même sans joindre la console ni le contrôleur ; il ne retire que ce qu'il a ajouté.

Vérifier :

```bash
sudo -l -U c.martin                # Linux : la ligne NOTAFTER
```

```powershell
net localgroup Administrateurs     # Windows
```

## Limites

- Ce qui a été lancé pendant l'élévation continue après : un shell root déjà ouvert (`sudo -i`), un
  service installé, une session Windows ouverte avec le jeton d'administrateur (jusqu'à sa fermeture).
  L'élévation borne l'**obtention** des droits ; le journal d'audit et celui de `sudo` disent ce qui a été
  fait.
- `sudo` garde en cache le mot de passe quelques minutes (`timestamp_timeout`) mais vérifie `NOTAFTER` à
  chaque commande.
- Les droits ne s'appliquent pas aux contrôleurs de domaine (utiliser les règles sudo « Tous les
  ordinateurs » ou les groupes d'administration du domaine).
- Une élévation donne root (Linux) ou Administrateurs (Windows), pas une liste de commandes : les groupes
  de commandes viendront plus tard.

## Journal d'audit

`elevation_rule.create`, `elevation_rule.update`, `elevation_rule.delete` ; `elevation.request`,
`elevation.approve`, `elevation.deny`, `elevation.revoke`, `elevation.cancel` (par le demandeur),
`elevation.expire` (fin d'une élévation ou demande sans réponse, par le système), `elevation.end` (règle
désactivée ou supprimée, compte désactivé ou supprimé), `elevation.notify` (e-mails).

## API

| Méthode et chemin | Permission | Rôle |
|---|---|---|
| `GET /policies/elevation` | `devices.read` | règles |
| `POST /policies/elevation`, `PUT`/`DELETE /policies/elevation/{id}` | `policies.write` | créer, modifier, supprimer une règle |
| `GET /elevations?status=` | `devices.read` | demandes (`open` = en attente et en cours), nombre en attente |
| `POST /elevations/{id}/approve`, `/deny`, `/revoke` | `elevation.approve` | décider (corps `{"note": "…"}` facultatif) |
| `GET`/`POST /account/elevations`, `POST /account/elevations/{id}/cancel` | session de Mon espace | règles ouvertes au compte, demander, retirer ou terminer |

Erreurs : `409 elevation_open` (demande déjà en attente ou en cours pour cette règle), `409
elevation_state` (demande déjà traitée), `403 not_eligible`, `403 self_approval`, `409 unsupported_login`,
`409 name_taken` (nom de règle). Détail dans `/api/openapi.yaml`.
