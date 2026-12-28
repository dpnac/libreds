# Ordinateurs Windows joints au domaine (libreds-agent)

L'agent `libreds-agent` existe aussi pour Windows : il joint l'ordinateur au domaine Active Directory
avec un **jeton** créé dans la console, sans mot de passe d'administrateur du domaine, puis applique
les règles définies dans LibreDS :

- **Règles sudo** : leurs groupes entrent dans le groupe local **Administrateurs** (la case « Sans mot
  de passe » ne change rien sous Windows : l'élévation passe par le contrôle de compte d'utilisateur) ;
- **Élévation temporaire** (agent 0.11.0) : un compte entre dans **Administrateurs** pour quelques heures
  après approbation ([elevation.md](elevation.md)) ;
- **Règles d'accès (HBAC)** : leurs groupes peuvent ouvrir une session sur l'ordinateur (droit
  « Permettre l'ouverture d'une session locale ») et entrent dans **Utilisateurs du Bureau à
  distance** (le Bureau à distance lui-même n'est pas activé par l'agent).

L'agent ne retire que les membres qu'il a ajoutés lui-même : les administrateurs locaux existants et
Domain Admins (ajouté par Windows lors de la jonction) restent en place.

## Prérequis

- Windows 10 ou 11 **Professionnel, Entreprise ou Éducation** (l'édition Famille ne peut pas joindre
  un domaine), Windows Server 2016 ou plus récent ; processeur x64.
- Nom de l'ordinateur de 15 caractères au plus (lettres, chiffres, tirets) : il devient le nom du
  compte d'ordinateur. Ne pas le renommer entre l'inscription et la jonction.
- Accès aux contrôleurs : DNS (53), Kerberos (88), LDAP (389), SMB (445), RPC (135 et ports
  dynamiques), NTP (123) ; accès HTTPS à la console.
- PowerShell lancé **en tant qu'administrateur**.

## Inscrire un ordinateur

1. Console → **Appareils → Ordinateurs → Ajouter un ordinateur** : nom du jeton, validité, nombre
   d'ordinateurs, unité d'organisation des comptes d'ordinateur.
2. Onglet **Windows** : copier le script et le coller dans PowerShell (administrateur) sur
   l'ordinateur. Le jeton n'est affiché qu'une fois.
3. Redémarrer l'ordinateur quand le script le propose : la jonction se termine au démarrage, puis
   l'agent applique les règles (une minute au plus).

Le script :

1. si le nom de la console est dans le domaine AD, ajoute une règle NRPT qui le fait résoudre par le
   contrôleur principal (l'agent la remplace par celle du domaine une fois joint) ;
2. télécharge l'installateur (`libreds-agent.msi`) depuis la console, avec `curl.exe` (Windows 10 et
   plus récents) ou PowerShell, et vérifie son empreinte SHA-256, donnée par la console avec le jeton
   (le certificat de la console peut ne pas encore être reconnu par Windows : c'est l'empreinte qui
   fait foi) ;
3. l'installe dans `C:\Program Files\LibreDS` avec le service **LibreDS Agent** (`libreds-agent`) ;
4. lance `libreds-agent.exe join`, avec le jeton passé par une variable d'environnement (jamais sur la
   ligne de commande). L'agent :
   - inscrit l'ordinateur ; LibreDS crée son compte d'ordinateur avec un mot de passe à usage unique ;
   - confie les noms du domaine aux contrôleurs par une règle NRPT (comme le domaine de routage de
     systemd-resolved sous Linux : le reste de la résolution DNS ne change pas) ; `--no-dns` laisse
     la résolution telle quelle ;
   - règle l'horloge sur les contrôleurs (Kerberos refuse un écart de plus de 5 minutes), puis la
     confie à la hiérarchie du domaine ; `--no-ntp` laisse l'horloge telle quelle ;
   - joint le domaine avec ce mot de passe (jonction « non sécurisée » d'un compte pré-créé, sans
     identifiant d'administrateur), que Windows remplace après le redémarrage.

Le script forme un seul bloc (`& { … }`) : collé dans PowerShell, il s'arrête à la première erreur.

Si la jonction échoue (DNS, horloge, réseau), corriger la cause puis relancer la commande `join` :
elle reprend sans nouveau jeton.

### Être prévenu quand l'ordinateur est prêt

À la création du jeton, cocher **Prévenir par e-mail quand un ordinateur est prêt** et donner une adresse
(par défaut celle de l'administrateur connecté). Pour chaque ordinateur inscrit avec ce jeton, LibreDS envoie :

- un e-mail « *NOM* a rejoint le domaine » quand l'agent a appliqué sa politique sans erreur (nom complet,
  système, adresses, unité d'organisation, jeton, dates, lien vers la console) ;
- un e-mail « *NOM* : enrôlement en erreur » à la première erreur signalée par l'agent, avec le message ;
  le redémarrage qui termine la jonction d'un ordinateur Windows n'est pas une erreur.

Chaque e-mail part une seule fois par ordinateur. L'envoi passe par **Envoi d'e-mails** (à configurer
d'abord) et figure dans l'audit (`device.notify`, réussi ou non, avec l'adresse). Le lien vers la console
utilise `http.public_url` ; sans ce réglage, l'e-mail n'en contient pas.

### Déploiement en nombre

L'installateur seul est disponible sur `https://CONSOLE/api/v1/agent/windows.msi` (et avec chaque
version publiée). Avec un outil de déploiement (Intune, RMM, script de démarrage), installer le MSI
(`msiexec /i libreds-agent.msi /qn`) puis lancer, en administrateur :

```powershell
$env:LIBREDS_AGENT_TOKEN = 'lds_enr_…'   # jeton à plusieurs utilisations
& "$env:ProgramFiles\LibreDS\libreds-agent.exe" join --url https://libreds.example.org --ca-sha256 EMPREINTE
```

## Règles appliquées

| Règle LibreDS | Effet sous Windows |
|---|---|
| Règle sudo (groupe G) | G membre du groupe local Administrateurs |
| Règle d'accès (groupe G) | G autorisé à ouvrir une session ; G membre de Utilisateurs du Bureau à distance |
| Élévation temporaire approuvée (compte C) | C membre du groupe local Administrateurs jusqu'à l'heure de fin |
| Aucune règle d'accès | seuls les administrateurs, les opérateurs de sauvegarde et les comptes locaux ouvrent une session |

Le droit « Permettre l'ouverture d'une session locale » est remplacé par : Administrateurs, Opérateurs
de sauvegarde, comptes locaux et groupes des règles d'accès. Sur un poste de travail, le groupe
Utilisateurs (donc tous les comptes du domaine) en sort : ajouter une règle d'accès pour les groupes
qui doivent utiliser les postes (par exemple « Domain Users » sur les ordinateurs choisis).

Si une GPO du domaine définit aussi ce droit, elle l'emporte à chaque actualisation et l'agent le
rétablit ensuite : ne configurer ce droit qu'à un seul endroit.

Avec le certificat automatique de la console, l'agent ajoute l'autorité interne de LibreDS aux
« Autorités de certification racines de confiance » de l'ordinateur (magasin `LocalMachine\Root`) :
Edge, Chrome et les outils Windows reconnaissent alors la console et les points d'entrée internes
(Firefox aussi, s'il suit les racines de Windows, ce qu'il fait par défaut). L'agent ne retire que les
autorités qu'il a ajoutées.

Les noms courts ne concernent que Linux : sous Windows, la connexion se fait avec
`ENTREPRISE\p.martin` ou `p.martin@entreprise.lan`, puis l'identifiant seul une fois le domaine
proposé par l'écran de connexion.

## Vérifier sur l'ordinateur

```powershell
& "$env:ProgramFiles\LibreDS\libreds-agent.exe" status   # domaine, compte, révision des règles
Get-Service libreds-agent
Get-Content C:\ProgramData\LibreDS\agent\agent.log -Tail 50
Get-DnsClientNrptRule                                     # règle « LibreDS »
Get-ChildItem Cert:\LocalMachine\Root | Where-Object Subject -like '*LibreDS*'   # autorité interne
w32tm /query /source
net localgroup Administrateurs
nltest /sc_verify:entreprise.lan                          # canal sécurisé avec le domaine
```

La page **Ordinateurs** indique dans la colonne **Règles** « À redémarrer » tant que la jonction attend le
redémarrage, puis « Appliquées » (« À jour » avant la 0.23.1), « En attente », « Injoignable » ou « Erreur » avec le message de l'agent ; « Jonction non
terminée » si le script s'est arrêté avant la fin de la jonction (le relancer).

L'état de l'agent (`C:\ProgramData\LibreDS\agent`) n'est lisible que par SYSTEM et les
administrateurs.

## Retirer un ordinateur

**Supprimer** dans la console supprime son compte d'ordinateur : plus aucun compte du domaine ne peut
s'y connecter. Pour le réinscrire : le sortir du domaine avec un compte administrateur local
(`Remove-Computer -WorkgroupName WORKGROUP -Force -Restart`), supprimer
`C:\ProgramData\LibreDS\agent\state.json`, puis relancer le script avec un nouveau jeton.
Désinstaller « LibreDS Agent » (Paramètres → Applications) retire le service.

## Administrateur local (LAPS)

Depuis l'agent 0.5.0, le mot de passe du compte Administrateur intégré peut être géré par LibreDS :
voir [laps.md](laps.md).

## Élévation temporaire

Depuis l'agent 0.11.0, le compte d'une élévation approuvée entre dans le groupe local Administrateurs à
la synchronisation suivante ; l'utilisateur ferme puis rouvre sa session pour en profiter. À l'heure de
fin, l'agent le retire, même si la console ou le contrôleur ne répondent pas. Voir
[elevation.md](elevation.md).

## Mettre à jour l'agent

Depuis la 0.23.0, l'agent se met à jour lui-même quand la console le lui demande (page **Mises à jour**,
section **Agents des ordinateurs** : voir [mises-a-jour.md](mises-a-jour.md#agents-des-ordinateurs)).

Un agent antérieur à 0.23.0 doit être mis à jour une fois à la main. Réinstaller le MSI servi par la
console : le service est arrêté, remplacé puis redémarré, l'inscription est conservée.

```powershell
curl.exe -k -f -sS -o "$env:TEMP\libreds-agent.msi" https://libreds.entreprise.lan/api/v1/agent/windows.msi
(Get-FileHash "$env:TEMP\libreds-agent.msi" -Algorithm SHA256).Hash   # à comparer à SHA256SUMS
msiexec /i "$env:TEMP\libreds-agent.msi" /qn
```

Depuis la 0.23.1, la page **Ordinateurs** donne cette commande toute prête (empreinte vérifiée) : colonne
**Agent**, lien **Mettre à jour…** d'un agent antérieur à 0.23.0.

## Limites

- Installateur x64 seulement, non signé.
- L'agent ne gère pas encore les GPO, BitLocker ni l'inventaire logiciel.
