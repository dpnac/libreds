# LibreDS 0.3.0 — notes de version

Les ordinateurs Windows rejoignent le domaine comme les serveurs Linux : un jeton de la console, aucun
mot de passe d'administrateur du domaine sur l'ordinateur, et les mêmes règles d'accès et règles sudo.

## Nouveautés

**Ordinateurs Windows** (guide [ordinateurs-windows.md](ordinateurs-windows.md))
- `libreds-agent` pour Windows 10, 11 et Server 2016 ou plus récent (x64), en installateur MSI : livré
  dans le paquet `libreds` et servi par la console (`/api/v1/agent/windows.msi`), joint à chaque
  version publiée.
- Page **Ordinateurs** (anciennement Serveurs Linux) : « Ajouter un ordinateur » donne, avec le jeton,
  un script PowerShell qui télécharge l'installateur, vérifie son empreinte SHA-256, l'installe et
  joint l'ordinateur au domaine.
- Jonction avec le mot de passe à usage unique du compte d'ordinateur créé par LibreDS (jonction non
  sécurisée d'un compte pré-créé), remplacé par Windows après le redémarrage ; noms du domaine
  confiés aux contrôleurs par une règle NRPT, horloge réglée sur eux.
- Service **LibreDS Agent** : chaque minute, groupes des règles sudo dans Administrateurs, groupes des
  règles d'accès autorisés à ouvrir une session et dans Utilisateurs du Bureau à distance. L'agent ne
  retire que ce qu'il a ajouté ; un contrôleur injoignable ne retire aucun droit.
- État « À redémarrer » dans la console tant que la jonction attend le redémarrage.
- Console nommée dans le domaine AD (connue des seuls contrôleurs) : les commandes de jonction
  contiennent `--dns ADRESSE` (Linux et Windows) et le script Windows ajoute une règle NRPT pour le nom
  de la console ; l'agent ne s'en sert que si le DNS du système ne trouve pas la console. Corrige
  l'échec `lookup … no such host` de `libreds-agent join` en 0.2.x.
- Autorité interne de LibreDS (certificat automatique de la console) installée par l'agent sur chaque
  ordinateur inscrit : magasin du système sous Linux (`update-ca-certificates` ou `update-ca-trust`),
  « Autorités de certification racines de confiance » sous Windows. L'agent ne retire que ce qu'il a
  ajouté. Les serveurs Linux inscrits en 0.2.x la reçoivent une fois leur agent mis à jour.
- État « Jonction non terminée » pour un ordinateur inscrit dont la commande `join` ne s'est pas
  terminée. Un agent qui redémarre ne fait plus passer l'ordinateur « En attente » pendant une minute
  (en 0.2.x, juste après la jonction, le démarrage du service effaçait la révision appliquée).

**Console**
- Les règles d'accès et sudo parlent d'ordinateurs (« Tous les ordinateurs », « Ordinateurs choisis »).
- Système de chaque ordinateur (Linux ou Windows) dans la liste.

**API**
- `GET /agent/windows.msi` (public) ; la création d'un jeton renvoie `windows.msi_url` et
  `windows.msi_sha256`, et `dns` (adresse du contrôleur principal) si le nom de la console est dans le
  domaine AD ; la politique des agents porte `trusted_cas` ; les ordinateurs portent `joined` ; les faits d'un ordinateur portent `platform` (`linux`, `windows`).

**Interne**
- Le cœur de l'agent (inscription, synchronisation, état) est commun (`internal/agent`) ; Linux
  (`internal/linuxagent`) et Windows (`internal/winagent`) n'en sont que les systèmes.

## Mise à jour

```sh
sudo apt update && sudo apt upgrade
```

Aucune migration. Les serveurs Linux déjà inscrits ne changent pas ; mettre à jour leur
`libreds-agent` quand c'est commode.

Attention sur les postes de travail Windows : sans règle d'accès pour eux, seuls les administrateurs
et les comptes locaux y ouvrent une session. Créer une règle d'accès (par exemple « Domain Users »
sur les ordinateurs choisis) avant d'inscrire des postes utilisés par tous.

## Vérifié

- Construction : agent Windows compilé et vérifié (`go vet`), MSI construit par wixl et relu
  (tables : service installé et démarré à l'installation, arrêté et retiré à la désinstallation,
  mise à jour d'une version à l'autre), inclus dans le paquet `libreds`.
- Logique de l'agent Windows testée hors Windows (Windows simulé) : jonction, NRPT,
  horloge, attente du redémarrage, renouvellement du mot de passe de l'ordinateur, membres ajoutés et
  retirés, droit d'ouverture de session (fichiers secedit), aucun retrait si un groupe est
  introuvable.
- Route de l'installateur, empreinte dans la réponse du jeton, script PowerShell affiché par la
  console.
- Sur un vrai Windows (après la 0.3.2) : script complet sur Windows 11 Professionnel 25H2 contre un
  contrôleur LibreDS (inscription, règle NRPT, horloge recalée sur les contrôleurs, jonction,
  redémarrage), état « À jour » dans la console, autorité interne reconnue par le navigateur.
- **Reste à dérouler** : Windows Server 2022, connexion d'un compte du domaine autorisé puis refusé,
  membre des Administrateurs ajouté puis retiré, `nltest /sc_verify`, mise à jour du MSI,
  désinstallation.
