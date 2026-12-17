# Administrateurs locaux (LAPS)

`libreds-agent` 0.5.0 donne au compte administrateur local de chaque ordinateur un mot de passe
aléatoire propre à la machine, conservé chiffré par LibreDS et changé régulièrement. Il sert quand le
domaine est injoignable (ordinateur hors réseau, relation d'approbation cassée, contrôleurs en panne).

| Plateforme | Compte géré |
|---|---|
| Windows | Administrateur intégré (RID 500), quel que soit son nom ; activé et déverrouillé s'il ne l'était pas |
| Linux | `root` (la connexion SSH de root reste celle de la configuration du serveur) |
| Contrôleurs de domaine | `root` de la machine, changé par le compagnon `libreds-dc` 0.5.2 ou plus récent |

## Activer

Page **Administrateurs locaux (LAPS)** (Appareils), carte **Réglages** :

- **Ordinateurs Windows**, **Serveurs Linux** et **Contrôleurs de domaine** : gestion activée par plateforme,
  désactivée par défaut ;
- **Changement tous les** : 1 à 365 jours (30 par défaut) ;
- **Changement après affichage** : 1 à 168 heures après le premier affichage (8 par défaut), ou jamais.

Dès l'activation, LibreDS demande un premier mot de passe à chaque ordinateur de la plateforme dont
l'agent est en 0.5.0 ou plus ; il apparaît dans la console à la synchronisation suivante (une minute
environ). Un agent plus ancien est signalé « Agent à mettre à jour ».

Arrêter la gestion ne change pas le mot de passe : le dernier reste affichable.

## Afficher et renouveler

- **Afficher** montre le mot de passe actuel et le précédent (pour un ordinateur restauré depuis une
  sauvegarde antérieure au dernier changement). Chaque affichage est tracé dans le journal d'audit
  (`device.laps_reveal`) avec l'administrateur ; le mot de passe est ensuite changé après le délai choisi, compté depuis le premier affichage
  (un nouvel affichage ne repousse pas le changement).
- **Renouveler** demande un nouveau mot de passe à la prochaine synchronisation (`device.laps_rotate`).
- Chaque changement appliqué par l'agent est tracé (`device.laps_change`, avec la raison : premier
  mot de passe, âge, après affichage ou manuel).

Ces deux actions exigent la permission `devices.secrets` (rôles administrateur global et appareils) ;
le rôle lecture seule voit l'état mais jamais le mot de passe.

## Contrôleurs de domaine

Le compagnon `libreds-dc` change le mot de passe de `root` sur la machine de chaque contrôleur, par la même
requête qu'il envoie chaque minute pour les règles sudo. Les mots de passe sont conservés par la console du
contrôleur principal : celui du **principal** est donc illisible quand ce contrôleur est en panne, au moment
où il servirait. Gardez pour lui un autre accès de secours (console de l'hyperviseur, mot de passe au
coffre). Celui du réplica reste lisible tant que le principal fonctionne.

Le compte `Administrator` du domaine n'est pas géré ici : c'est un compte de l'annuaire, pas un compte local.
Gardez-lui un mot de passe long, conservé hors de LibreDS.

Audit : `dc.laps_change`, `dc.laps_reveal`, `dc.laps_rotate`.

## Fonctionnement

1. À la synchronisation, LibreDS demande un changement (premier mot de passe, âge dépassé, affiché
   depuis le délai choisi, ou demande manuelle).
2. L'agent tire un mot de passe de 24 caractères (minuscules, majuscules, chiffres, `-_.+!#%=`, sans
   caractères ambigus), l'enregistre dans son état (lisible par SYSTEM / root seulement) **avant** de
   l'appliquer, puis l'applique : `NetUserSetInfo` sous Windows, `chpasswd` (mot de passe sur l'entrée
   standard) sous Linux.
3. Il l'envoie à la synchronisation suivante, aussitôt, et le renvoie tant que LibreDS n'a pas confirmé
   la réception ; il l'efface ensuite de son état. Une console injoignable ne fait donc jamais perdre un
   mot de passe appliqué.
4. LibreDS le chiffre avec la clé maîtresse (jamais dans les journaux ni dans l'audit) et garde le
   précédent.

En cas d'échec (par exemple une stratégie de mots de passe locale qui refuse le mot de passe), l'erreur
de l'agent s'affiche sur la page et le changement est redemandé une heure plus tard ; l'ancien mot de
passe reste valable et affichable.

## Limites

- Un seul compte par ordinateur (l'administrateur intégré ou root), pas de compte au choix.
- Le mot de passe n'est pas écrit dans l'annuaire (attributs `ms-LAPS-*`) : il n'est lisible que dans
  LibreDS.
