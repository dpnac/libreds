# LibreDS 0.11.0 — notes de version

**Élévation temporaire** : un utilisateur demande des droits d'administrateur pour quelques heures, un
approbateur accepte ou refuse, et les ordinateurs retirent les droits seuls à l'heure dite. Migration `0043`.
Documentation : [docs/elevation.md](elevation.md).

## Règles (Politiques → Élévation temporaire)

- Groupes autorisés à demander, ordinateurs (liste ou tous, jamais les contrôleurs), durée maximale de 1 à
  8 heures, `sudo` avec ou sans mot de passe, règle active ou non (`policies.write`).
- Désactiver ou supprimer une règle annule ses demandes en attente et met fin à ses élévations en cours.

## Demandes (Mon espace)

- Section **Élévation temporaire**, visible seulement pour les membres des groupes d'une règle : droit,
  durée, motif. Une demande en attente ou en cours par règle ; retrait ou fin anticipée par l'utilisateur.
- La durée court à partir de l'approbation ; une demande sans réponse expire après 24 heures.

## Approbation

- Onglet **Demandes** de la page, avec le nombre de demandes en attente et un historique filtrable.
- Nouvelle permission **`elevation.approve`**, donnée au rôle **Administrateur des appareils** (et à
  l'administrateur global) ; approuver, refuser ou retirer, avec un commentaire facultatif.
- Personne n'approuve sa propre demande. À l'approbation, LibreDS revérifie que le compte est actif et
  toujours dans un groupe de la règle. Désactiver, faire partir ou supprimer le compte met fin à ses
  élévations.
- E-mails (si un serveur SMTP est configuré) : la demande aux approbateurs, la décision au demandeur.
- Audit `elevation_rule.*` et `elevation.*` (demande, décision, fin, expiration, e-mails).

## Ordinateurs (libreds-agent 0.11.0)

- **Linux** : ligne `sudo` du compte avec `NOTAFTER` dans `/etc/sudoers.d/libreds` (vérifiée par `visudo`) ;
  `sudo` refuse lui-même après l'heure de fin.
  Avec sudo-rs (sans `NOTAFTER`), l'agent écrit la ligne sans heure de fin et la retire lui-même.
- **Windows** : le compte entre dans le groupe local **Administrateurs** ; fermer puis rouvrir la session.
- À l'heure de fin, l'agent retire les droits même si la console ne répond pas.
- L'agent annonce la fonction `elevation` : un agent plus ancien ne reçoit pas les élévations et sa politique
  ne change pas.

## API

`/policies/elevation`, `/elevations` (`approve`, `deny`, `revoke`) et `/account/elevations` : voir
`/api/openapi.yaml`.

## Mise à jour

```bash
sudo apt update && sudo apt install libreds
```

Puis `libreds-agent` sur les serveurs Linux (`sudo apt install libreds-agent`) et le MSI 0.11.0 sur les
ordinateurs Windows qui doivent recevoir les élévations. Les contrôleurs n'ont pas besoin d'être mis à jour.
