# LibreDS 0.7.3 — notes de version

Version de sécurité. Elle corrige les points de priorité moyenne de l'audit du code. Mise à jour recommandée
sur tous les contrôleurs et les ordinateurs Windows.

## Corrections de sécurité

- **Second facteur (TOTP, codes de secours)** : les codes faux sont comptés par compte, à part des mots de passe
  faux ; un bon mot de passe ne remet plus le compteur à zéro, seul un bon code le fait. Le 5ᵉ code faux d'affilée
  met fin à la connexion en cours (« Trop de codes incorrects : reconnectez-vous avec votre mot de passe ») ;
  tous les 10 codes faux, le compte est verrouillé, deux fois plus longtemps à chaque fois (15 min, 30 min, 1 h…
  au plus un jour). Cela vaut pour la console, l'ajout d'un réplica, le SSO et le facteur de la console utilisé
  par un administrateur lié dans le SSO.
- **Limitation de débit IPv6** : les adresses IPv6 sont comptées par réseau /64 (un abonné en reçoit
  habituellement un entier).
- **CA interne** : la console d'un réplica n'obtient plus de certificat pour un nom joker (`*.…`), le nom d'un
  point d'entrée, un nom de la console principale ou un nom de service public sous le domaine de messagerie
  (`www`, `mail`, `autodiscover`…).
- **Mot de passe root des contrôleurs** : l'afficher ou le renouveler exige la nouvelle permission
  `controllers.secrets`, réservée à l'administrateur global. L'administrateur des appareils garde les mots de
  passe des ordinateurs.
- **SSO, `prompt=login` et `max_age`** : une application qui demande une nouvelle saisie du mot de passe
  l'obtient. La page de connexion la redemande (« Cette application demande de saisir à nouveau votre mot de
  passe »), la nouvelle session remplace l'ancienne ; une demande silencieuse (`prompt=none`) reçoit
  `login_required`.
- **Agent Windows** : le dossier `C:\ProgramData\LibreDS\agent` est créé protégé (SYSTEM et Administrateurs,
  propriétaire Administrateurs) et revérifié à chaque démarrage. Un dossier créé auparavant par un autre
  utilisateur, ou une jonction, est renommé en `….untrusted-<date>` (à examiner puis supprimer) ; l'ordinateur doit
  alors être réinscrit.
- **SYSVOL** : la copie du principal vers les réplicas passe par TLS. Le module rsync du principal n'écoute plus que
  sur la boucle locale ; son compagnon sert le port 873 en TLS, et les deux contrôleurs se prouvent mutuellement
  qu'ils connaissent le secret SYSVOL, lié à la session TLS : personne sur le chemin ne peut lire ni modifier les
  scripts de GPO copiés. Le passage se fait de lui-même quand le principal et tous les réplicas sont en 0.7.3.

## Mise à jour

Sur le contrôleur principal, puis sur le réplica, puis sur les serveurs et ordinateurs (agents) :

```sh
sudo apt update && sudo apt upgrade
```

Migration `0028` (compteurs du second facteur, état de la copie SYSVOL), appliquée à l'installation. Tant que le
réplica n'est pas à jour, SYSVOL continue d'être copié comme avant ; quelques minutes après sa mise à jour, la
copie passe en TLS (port 873 inchangé, aucune règle de pare-feu à modifier).

## Non retenu

- Contraintes de noms (`NameConstraints`) sur la CA interne : la CA existante est épinglée par les agents et signe
  aussi les points d'entrée internes, dont les noms sont libres ; les restrictions ci-dessus s'appliquent à la
  place.
