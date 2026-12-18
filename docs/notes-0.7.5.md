# LibreDS 0.7.5 — notes de version

## TACACS+ pour les équipements réseau

Les contrôleurs de domaine servent désormais **TACACS+** sur le port **TCP 49** : les administrateurs des
commutateurs, routeurs et pare-feu se connectent avec leur compte de l'annuaire. Page **Wi-Fi, VPN &
réseau**, onglet **TACACS+** :

- **équipements** (adresse ou réseau IPv4/IPv6, secret partagé affiché une seule fois puis chiffré) ;
- **règles** ordonnées : groupes, équipements, **niveau de privilège** (0 à 15) et **commandes** autorisées
  ou interdites (`show`, `conf*`, `show running*`…) ; sans règle, pas d'accès même avec le bon mot de passe ;
- **journal** des connexions, des commandes (acceptées ou refusées) et de la comptabilité, conservé 90 jours.

Le serveur est intégré à `libreds-dc` (rien à installer) ; les mots de passe sont vérifiés par Samba comme
pour RADIUS. Les paquets non masqués par le secret sont refusés. Exemple de configuration Cisco et détails
dans [tacacs.md](tacacs.md).

## Console

- **Unités d'organisation** : les boutons « + Sous-unité », « Modifier » et « Supprimer » sont alignés d'une
  ligne à l'autre ; afficher les conteneurs intégrés ne décale plus les colonnes ; le chemin LDAP passe à la
  ligne après une virgule.

## Mise à jour

Sur le contrôleur principal, puis sur le réplica :

```sh
sudo apt update && sudo apt upgrade
```

Migration `0030` (tables `tacacs_*`, TACACS+ désactivé par défaut). Pour l'utiliser, ouvrir **TCP 49** des
deux contrôleurs aux équipements réseau, puis activer TACACS+ dans la console.
