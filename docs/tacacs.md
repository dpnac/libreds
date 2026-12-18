# Administration des équipements réseau (TACACS+)

LibreDS 0.7.5 sert **TACACS+** (RFC 8907) depuis chaque contrôleur de domaine : les administrateurs des
commutateurs, routeurs et pare-feu s'y connectent avec leur compte de l'annuaire, reçoivent un niveau de
privilège, et chaque commande peut être autorisée puis tracée. Authentification, autorisation et
comptabilité passent par le même port, **TCP 49**.

Le serveur est intégré au compagnon `libreds-dc` (bibliothèque Go `tacquito`, licence MIT) : aucun paquet à
installer, rien à configurer à la main sur les contrôleurs.

## Fonctionnement

| Étape | Ce que fait le contrôleur |
|---|---|
| Connexion (PAP, ou ASCII : nom puis mot de passe masqué) | vérifie le mot de passe auprès de Samba (`ntlm_auth`), puis cherche une règle |
| Ouverture de session (`service=shell`) | répond le niveau de privilège de la règle (`priv-lvl`) |
| Commande (`cmd=…`) | l'autorise ou la refuse selon les commandes de la règle et son niveau |
| Comptabilité (début, fin, suivi) | l'enregistre dans le journal |

Le mot de passe n'est jamais stocké ni journalisé. Un compte désactivé, expiré, verrouillé ou dont le mot de
passe a expiré est refusé ; les échecs comptent pour le verrouillage de l'annuaire, comme pour RADIUS.
Identifiants acceptés : `emma.moreau`, `ENTREPRISE\emma.moreau` ou `emma.moreau@entreprise.lan`.

**Sans règle, pas d'accès** : un bon mot de passe ne suffit pas. Un `enable` vers un niveau supérieur à
celui de la règle est refusé (le mot de passe demandé est celui du compte).

## Activer

Page **Wi-Fi, VPN & réseau**, onglet **TACACS+** (permission `policies.write`) : cocher **Activer TACACS+**.
À leur synchronisation suivante (une minute au plus), les contrôleurs à jour (`libreds-dc` 0.7.5) ouvrent
le port TCP 49. Comme pour RADIUS, Samba doit accepter les réponses de type MS-CHAPv2 : le compagnon ajoute
`ntlm auth = mschapv2-and-ntlmv2-only` à `smb.conf` si besoin.

La carte **Serveurs TACACS+** montre l'état de chaque contrôleur ; une erreur (port déjà pris par un autre
serveur TACACS+, par exemple) y est affichée. Après un redémarrage, le compagnon reprend la dernière
configuration reçue (`/etc/libreds-dc/tacacs.json`, lisible par root seulement) sans attendre la console.

### Réseau

Ouvrir **TCP 49** vers les **deux** contrôleurs, depuis l'interface de gestion des équipements, et déclarer
les deux sur chaque équipement : si l'un est arrêté, l'autre répond.

TACACS+ masque le contenu des paquets avec le secret partagé (MD5, RFC 8907) sans le chiffrer réellement :
le garder sur un réseau d'administration. Les paquets non masqués (option « unencrypted ») sont refusés.

## Équipements

**+ Équipement**, puis :

- **Nom** et **description** ;
- **Adresse ou réseau** : adresse source des connexions (IPv4 ou IPv6), ou un réseau (`192.0.2.0/24`) pour
  plusieurs équipements partageant un secret. L'adresse la plus précise l'emporte ;
- **Secret partagé** : généré (24 caractères, recommandé) ou saisi. Il est affiché **une seule fois**, puis
  conservé chiffré par la console (clé maîtresse) et transmis aux contrôleurs.

**Nouveau secret** en génère un autre (l'ancien cesse de fonctionner à la synchronisation suivante).
Un équipement désactivé ou inconnu est ignoré : la connexion est fermée et le compagnon l'écrit dans son
journal (une fois par heure et par adresse : `journalctl -u libreds-dc`).

## Règles

Évaluées **dans l'ordre** : la première dont les groupes contiennent le compte (groupes imbriqués compris)
et qui couvre l'équipement s'applique.

- **Groupes** : groupes de sécurité de l'annuaire ;
- **Équipements** : tous, ou une liste ;
- **Niveau de privilège** : 0 à 15 (15 : administration complète chez Cisco ; 1 : consultation) ;
- **Commandes autorisées** et **interdites**, une par ligne.

Une ligne couvre les commandes qui **commencent par ses mots** : `show` couvre `show version` et
`show interfaces status`. Un mot terminé par `*` est un préfixe (`conf*` couvre `configure`), `*` seul couvre
un mot quelconque. Les majuscules sont indifférentes. Les interdites l'emportent ; sans commande autorisée,
tout ce qui n'est pas interdit est permis.

Exemple :

| Règle | Groupes | Niveau | Autorisées | Interdites |
|---|---|---|---|---|
| Administrateurs réseau | Admins réseau | 15 | — | — |
| Support (lecture) | Support N1 | 1 | `show`, `ping`, `traceroute` | `show running*` |

Les commandes sont comparées telles que l'équipement les envoie : Cisco IOS les envoie en entier
(`sh run` devient `show running-config`).

## Exemple : Cisco IOS / IOS-XE

Valeurs fictives : contrôleurs `192.0.2.11` et `192.0.2.12`, secret affiché par la console. Garder un compte
local de secours (`local`) : il ne sert que si aucun contrôleur ne répond.

```
aaa new-model
tacacs server dc1
 address ipv4 192.0.2.11
 key <secret>
tacacs server dc2
 address ipv4 192.0.2.12
 key <secret>
aaa group server tacacs+ LIBREDS
 server name dc1
 server name dc2
 ip tacacs source-interface Vlan100
aaa authentication login default group LIBREDS local
aaa authorization exec default group LIBREDS local
aaa authorization commands 1 default group LIBREDS local
aaa authorization commands 15 default group LIBREDS local
aaa accounting exec default start-stop group LIBREDS
aaa accounting commands 1 default start-stop group LIBREDS
aaa accounting commands 15 default start-stop group LIBREDS
```

`aaa authorization exec` place l'administrateur directement au niveau de sa règle ; les lignes
`authorization commands` font vérifier chaque commande (sans elles, seul le niveau compte). Les autres
constructeurs (Juniper, Aruba, Fortinet, MikroTik…) ont des réglages équivalents : serveur, port 49, secret,
authentification PAP ou ASCII, autorisation `shell` avec `priv-lvl`.

## Journal

Onglet **Journal** : connexions, commandes (acceptées ou refusées, avec la règle) et comptabilité, avec le
compte, l'adresse d'où il se connecte (`rem_addr`), l'équipement et le contrôleur. Recherche par compte,
commande ou adresse ; filtres par type, résultat et équipement. Conservé **90 jours**.

Raisons de refus : mot de passe incorrect, compte inconnu, désactivé, verrouillé ou expiré, aucune règle,
commande non autorisée, demande non prise en charge (changement de mot de passe, service autre que `shell`).

## Désactiver

Décocher **Activer TACACS+** : les contrôleurs ferment le port 49 et oublient les secrets
(`tacacs.json` supprimé). Équipements, règles et journal restent dans la console.

## API

| Méthode | Chemin | Permission |
|---|---|---|
| GET / PUT | `/api/v1/tacacs/settings` | `devices.read` / `policies.write` |
| GET / POST | `/api/v1/tacacs/devices` | `devices.read` / `policies.write` |
| PATCH / DELETE | `/api/v1/tacacs/devices/{id}` | `policies.write` |
| POST | `/api/v1/tacacs/devices/{id}/secret` | `policies.write` |
| GET / POST | `/api/v1/tacacs/rules` | `devices.read` / `policies.write` |
| PUT | `/api/v1/tacacs/rules/order` | `policies.write` |
| PATCH / DELETE | `/api/v1/tacacs/rules/{id}` | `policies.write` |
| GET | `/api/v1/tacacs/events` | `devices.read` |

Audit : `tacacs.settings_update`, `tacacs.device_create`, `tacacs.device_update`, `tacacs.device_secret`,
`tacacs.device_delete`, `tacacs.rule_create`, `tacacs.rule_update`, `tacacs.rules_order`,
`tacacs.rule_delete` (jamais de secret).
