# LibreDS 0.8.7 — notes de version

Console uniquement : rien de nouveau pour les contrôleurs, les agents ni `libreds-cli`.

## Session expirée : retour à la page de connexion

Quand la session d'administration expire (inactivité ou durée maximale), la console ne laisse plus la page
ouverte avec des erreurs « Votre session a expiré » :

- la première réponse « session terminée » de l'API renvoie à la **page de connexion**, qui explique pourquoi
  et garde l'identifiant ;
- une page restée ouverte sans action est vérifiée une fois le délai d'inactivité passé (la vérification ne
  prolonge pas une session inactive) ;
- un rechargement de la page après l'expiration affiche la même explication (repère propre à l'onglet) ;
- après la reconnexion, retour à la **page où l'on était** (adresse et filtres compris) ;
- une déconnexion volontaire n'affiche pas d'explication et ramène à l'accueil.

## Code de double authentification en six cases

Le code de l'application d'authentification se saisit dans **six cases**, un chiffre par case : passage
automatique à la case suivante, retour arrière et flèches, collage d'un code entier (espaces ignorés),
remplissage automatique par le navigateur ou le téléphone, et envoi dès le sixième chiffre. Un code refusé
vide les cases et remet le curseur dans la première.

**Utiliser un code de secours** bascule vers un champ texte pour un code de secours. Les six cases servent à la
connexion à la console, à la connexion SSO, à l'activation de la double authentification, aux confirmations de
Mon espace et à l'assistant d'installation.
