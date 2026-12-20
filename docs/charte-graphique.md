# Charte graphique de la console LibreDS

Référence visuelle de la console d'administration, de Mon espace et des pages de connexion.
Les valeurs viennent de `web/src/app.css` (variables CSS) et des composants de `web/src/lib/components/`.
Toute nouvelle page reprend ces éléments plutôt que d'en créer d'autres.

## Principes

- **Sobre et dense** : une console d'exploitation, pas un site vitrine. Fond gris clair, cartes blanches,
  une seule couleur d'accent.
- **Lisible d'abord** : texte foncé sur fond clair, contraste ≥ 4,5:1 partout (WCAG AA), y compris
  pour les couleurs choisies dans la personnalisation.
- **En français** : tous les textes de l'interface, phrases courtes, vouvoiement, sans jargon quand un mot
  courant existe (« Ordinateurs » plutôt que « Endpoints »). Les noms techniques (attributs LDAP,
  commandes) restent tels quels, en police à chasse fixe.
- **Données fictives** dans les captures, exemples et maquettes : `entreprise.lan`, `entreprise.fr`,
  `192.0.2.x`, `198.51.100.x`, `203.0.113.x`, `2001:db8::`.

## Couleurs

### Base

| Rôle | Variable | Valeur | Usage |
|---|---|---|---|
| Fond de page | `--bg` | `#f5f6f8` | Arrière-plan général |
| Surface | `--surface` | `#ffffff` | Cartes, fenêtres, champs, en-tête |
| Texte | `--text` | `#101828` | Texte courant, titres |
| Texte secondaire | `--muted` | `#475467` | Aides, descriptions, en-têtes de tableau |
| Bordure | `--border` | `#e4e7ec` | Cartes, séparations |
| Bordure forte | `--border-strong` | `#d0d5dd` | Champs, boutons secondaires |
| Ligne de tableau | `--line` | `#eef0f3` | Séparation des lignes |

### Accent

| Rôle | Variable | Valeur | Usage |
|---|---|---|---|
| Principale | `--primary` | `#3b5bdb` | Bouton principal, logo, focus |
| Principale survolée | `--primary-hover` | `#2f4bc0` | Survol du bouton principal |
| Lien | `--link` | `#3047c9` | Liens, boutons texte, puces « accent » |
| Lien survolé | — | `#1f2f8f` | Survol d'un lien |
| Fond accent | `--accent-bg` | `#eef2ff` | Messages d'information, ligne sélectionnée (`#f5f7ff`) |

La couleur principale est remplaçable dans **Personnalisation** (pages de connexion et Mon espace) ; LibreDS
refuse une couleur dont le contraste avec le blanc est inférieur à 4,5.

### États

| État | Texte | Fond | Bordure | Usage |
|---|---|---|---|---|
| Succès | `--ok` `#067647` | `--ok-bg` `#ecfdf3` | — | « Actif », « À jour », confirmation |
| Avertissement | `--warn` `#b54708` | `--warn-bg` `#fffaeb` | — | « À changer », expiration proche |
| Danger | `--danger` `#b42318` | `--danger-bg` `#fef3f2` | `--danger-border` `#fda29b` | Erreur, suppression, « Désactivé » |
| Neutre | `#344054` | `#f2f4f7` | — | Puces sans état |

Une couleur d'état ne porte jamais seule l'information : le libellé (« Actif », « Verrouillé ») est toujours écrit.

### Barre latérale

| Rôle | Variable | Valeur |
|---|---|---|
| Fond | `--side` | `#0f172a` |
| Survol, entrée active | `--side-hover` | `#1e293b` |
| Texte | `--side-text` | `#cbd5e1` |
| Titres de groupe, mentions | `--side-muted` | `#94a3b8` |

### Contrastes vérifiés

| Texte / fond | Rapport |
|---|---|
| `#101828` sur `#ffffff` | 17,8:1 |
| `#475467` sur `#ffffff` | 7,7:1 |
| `#475467` sur `#f5f6f8` | 7,1:1 |
| Blanc sur `#3b5bdb` (bouton principal) | 5,7:1 |
| `#3047c9` sur `#ffffff` (lien) | 7,3:1 |
| `#cbd5e1` sur `#0f172a` (menu) | 12,0:1 |
| `#94a3b8` sur `#0f172a` (groupes du menu) | 7,0:1 |
| `#b42318` sur `#fef3f2` | 6,1:1 |
| `#067647` sur `#ecfdf3` | 5,4:1 |
| `#b54708` sur `#fffaeb` | 5,2:1 |

## Typographie

- **Police** : Inter Variable (paquet `@fontsource-variable/inter`, servie par la console, aucune requête
  externe), repli `Inter, system-ui, sans-serif`.
- **Chasse fixe** (`--mono`) : `ui-monospace, Menlo, monospace` pour identifiants, DN, UPN, adresses IP,
  empreintes, commandes, attributs LDAP (classe `.mono`, balise `code`).

| Élément | Taille | Graisse |
|---|---|---|
| Texte courant | 14 px, interligne 1,45 | 400 |
| Petit texte (`.small`), aides | 13 px | 400 |
| Titre de page (`h1`) | 26 px | 700 |
| Titre de carte ou de fenêtre (`h2`) | 16 px | 600–700 |
| En-tête de tableau | 12 px, majuscules, espacement 0,04 em | 600 |
| Titre de groupe du menu | 11 px, majuscules, espacement 0,08 em | 400 |
| Puce (`.chip`) | 12 px | 500 |
| Bouton | 14 px (13 px pour `.sm`) | 500 (600 pour le principal) |
| Code TOTP (`.inp.code`) | 18 px, espacement 0,3 em | 400 |

## Logo

- Pictogramme : bouclier au trait blanc (épaisseur 2) dans un carré arrondi (rayon 8 px sur 32 px) de la
  couleur principale ; à côté, « LibreDS » en 15 px gras, sous-titre 12 px (« Console d'administration »).
- Favicon : même bouclier sur `#3B5BDB` (`web/static/favicon.svg`).
- Logo personnalisé (Personnalisation) : posé sur un cartouche blanc, 160 px de large au plus ; le nom n'est
  plus écrit à côté s'il n'est pas renseigné. SVG filtré, images PNG/JPEG/WebP.
- Le lien « Code source » en bas du menu est conservé (licence AGPL).

## Mise en page

- **Coque** : menu latéral fixe de 248 px, en-tête blanc (recherche Ctrl+K, avatar, déconnexion), contenu de
  1280 px au plus avec des marges de 28 × 32 px.
- **Menu** par groupes : Général, Identités, Appareils, Politiques, Authentification… ; une entrée pas encore
  disponible est grisée (opacité 0,55).
- **En-tête de page** (`.page-head`) : titre, une ligne d'explication en texte secondaire, actions alignées à
  droite (bouton principal en dernier).
- **Liste + fiche** : tableau à gauche, fiche détaillée à droite (carte), ligne sélectionnée en `#f5f7ff`.
- **Espacements** : 8 px entre éléments d'une ligne (`.row`), 14 px dans une pile (`.stack`), 16–24 px entre
  cartes ; indicateurs en grille de colonnes de 200 px minimum (`.grid-kpi`).
- **Rayons** : 8 px (champs, boutons, messages), 10 px (notifications), 12 px (cartes), 14 px (fenêtres),
  999 px (puces), 50 % (avatars).
- **Ombres** : seulement pour ce qui flotte (notifications, menu mobile) ; les cartes n'ont qu'une bordure.

## Composants

### Boutons

| Classe | Rendu | Usage |
|---|---|---|
| `.btnp` | Fond `--primary`, texte blanc | Une seule action principale par vue (« Créer », « Enregistrer ») |
| `.btn` | Fond blanc, bordure forte | Actions secondaires, « Annuler » |
| `.btn.sm` | Version compacte | Actions dans une fiche ou une ligne |
| `.btn.danger` | Texte et bordure rouges | Supprimer, Désactiver |
| `.lnk` | Texte lien, sans cadre | Action discrète (« Fermer », « Afficher ») |

Désactivé : opacité 0,55, curseur interdit. Libellés à l'infinitif ou en nom court, sans point final ; « … »
quand l'action ouvre une étape de confirmation (« Départ… »). Dans une fenêtre : « Annuler » puis l'action,
alignés à droite.

### Champs

- `.inp` : bordure forte, rayon 8 px, padding 9 × 10 px ; focus = contour `#c7d2fe` de 2 px + bordure principale.
- Libellé au-dessus (`label.field`, 13 px, 500), aide en petit texte secondaire dessous.
- Erreur d'un champ : message sous le champ, en rouge, à côté de la valeur fautive.
- Codes TOTP : composant `CodeInput` (six cases, collage accepté, lien vers un code de secours).

### Tableaux

- Classe `.t` : en-têtes gris `#f9fafb` en majuscules, lignes séparées par `--line`, cellules 11 × 16 px.
- Ligne cliquable (`tr.clickable`) : survol `#f5f7ff`. Colonnes secondaires masquées sur mobile (`.hide-m`).
- Liste vide : une ligne en texte secondaire (« Aucun utilisateur ne correspond. »).

### Cartes et fiches

- `.card` (+ `.pad` : 20 px) ; fiche détaillée : avatar, nom, ligne secondaire, puces d'état, puis une liste
  clé / valeur (`dl.kv`), puis les sections, puis les actions.

### Puces (`.chip`)

`ok`, `warn`, `bad`, `accent` ou neutre ; texte court (« Actif », « Intégré », « n'expire jamais »).

### Messages (`.alert`)

`error`, `warn`, `ok`, `info` ; 13 px, rayon 8 px ; une phrase qui dit quoi faire, pas un code d'erreur
(les codes de l'API sont traduits dans `web/src/lib/i18n.ts`).

### Fenêtres (`Modal`)

- `<dialog>` natif, 520 px (option `wide` : 880 px), rayon 14 px, fond assombri `rgba(15, 23, 42, .45)`.
- Titre + croix « Fermer » ; Échap ferme. Une fenêtre = une tâche.
- Secret affiché une seule fois (mot de passe, jeton) : dans une fenêtre, avec « Copier » et l'avertissement
  qu'il ne sera plus affiché.

### Notifications

Bandeau sombre `#0f172a` en bas au centre, texte blanc 14 px, quelques secondes ; pour confirmer une action
réussie (« Départ de c.martin traité »).

### Avatars

Cercle `#e0e7ff`, initiales en `--link`, 600 ; 32 px dans les listes, 36 px dans l'en-tête, plus grand dans une fiche.

## Mobile (≤ 760 px)

- Le menu devient un tiroir latéral (280 px, 85 % de la largeur au plus) ouvert par le bouton ☰, avec fond
  assombri ; animation coupée si `prefers-reduced-motion`.
- En-tête collant, marges latérales de 16 px.
- Tableaux : colonnes `.hide-m` masquées ; fiches en pleine largeur sous la liste.
- Fenêtres : pleine largeur moins 32 px ; boutons pouvant passer en pleine largeur.

## Pages de connexion et Mon espace

- Carte centrée de 420 px (560 px pour les parcours larges), padding 28 px, sur le fond de la
  personnalisation (couleur ou image) ; pied de page de la personnalisation sur un cartouche blanc à 85 %.
- Textes d'accueil et d'aide de la personnalisation ; le reste suit cette charte.

## Accessibilité

- Contraste AA (4,5:1) pour tout texte ; focus visible sur les champs et boutons.
- Libellés `aria-label` sur les boutons-icônes (×, ☰) et les champs de recherche.
- Aucune information portée par la couleur seule ; dates en clair (« il y a 3 h », « 24/02/2027 »).
- Pas de dépendance à un service externe (polices, icônes, scripts) : la console fonctionne hors ligne.

## Ton des textes

- Phrases courtes, à l'impératif pour les actions (« Choisissez les actions à appliquer. »).
- Dire la conséquence : « Le compte ne pourra plus se connecter. » plutôt que « Êtes-vous sûr ? ».
- Unités et formats français : espace insécable avant `:` `;` `?` `!`, virgule décimale, dates JJ/MM/AAAA,
  heures sur 24 h.
- Apostrophe typographique (’) dans l'interface.
