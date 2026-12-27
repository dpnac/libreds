// Texts of the security score: one entry per check id of internal/secscore.

import type { SecurityCategory, SecurityCheck } from '#lib/api.ts';

export const categoryLabels: Record<SecurityCategory, string> = {
	identities: 'Identités',
	admins: 'Administrateurs',
	devices: 'Ordinateurs',
	infrastructure: 'Infrastructure',
	operations: 'Exploitation'
};

interface CheckText {
	title: string;
	// Why the check matters.
	risk: string;
	// What to do; the link of the check leads to the page.
	fix: string;
	// Label of the list of items at fault.
	items?: string;
	action: string;
}

export const checkTexts: Record<string, CheckText> = {
	user_mfa: {
		title: 'Second facteur des utilisateurs',
		risk: 'Un mot de passe deviné ou hameçonné suffit à ouvrir les applications d’un compte sans second facteur.',
		fix: 'Demandez aux utilisateurs d’enregistrer un second facteur (passkey, TOTP, carte à puce) depuis Mon espace, ou donnez-leur un passe d’accès temporaire, ou exigez-le dans le SSO.',
		items: 'Comptes sans second facteur',
		action: 'Voir la vue MFA'
	},
	sso_require_mfa: {
		title: 'Second facteur exigé à la connexion',
		risk: 'Tant que le second facteur n’est pas exigé, un compte qui n’en a pas se connecte avec son seul mot de passe.',
		fix: 'Activez « MFA obligatoire » dans les réglages du SSO, ou une règle d’accès conditionnel active qui exige la MFA pour tous.',
		action: 'Ouvrir le SSO'
	},
	password_policy: {
		title: 'Politique de mots de passe',
		risk: 'Des mots de passe courts ou sans verrouillage après des essais ratés se devinent facilement.',
		fix: 'Longueur minimale d’au moins 12 caractères, complexité, verrouillage après 10 essais au plus.',
		action: 'Modifier la politique'
	},
	inactive_users: {
		title: 'Comptes inactifs',
		risk: 'Un compte qui ne sert plus (départ oublié, compte de test) peut être utilisé sans que personne ne le remarque.',
		fix: 'Désactivez ou supprimez les comptes sans connexion depuis 90 jours (la date de dernière connexion de l’annuaire est à 14 jours près).',
		items: 'Comptes sans connexion depuis 90 jours',
		action: 'Voir les utilisateurs'
	},
	console_admin_mfa: {
		title: 'Second facteur des administrateurs de la console',
		risk: 'Un compte d’administration de la console protégé par son seul mot de passe donne la main sur tout l’annuaire.',
		fix: 'Chaque administrateur de la console doit enregistrer son TOTP.',
		items: 'Administrateurs sans TOTP',
		action: 'Voir la vue MFA'
	},
	admin_count: {
		title: 'Nombre de comptes à privilèges',
		risk: 'Chaque compte membre des groupes d’administration de l’annuaire est une cible de choix.',
		fix: 'Gardez 5 comptes à privilèges au plus et donnez des droits délégués (rôles de la console, élévation temporaire) aux autres.',
		items: 'Comptes à privilèges',
		action: 'Voir les groupes'
	},
	inactive_admins: {
		title: 'Comptes à privilèges inactifs',
		risk: 'Un compte à privilèges oublié garde tous ses droits.',
		fix: 'Retirez des groupes d’administration ou désactivez les comptes sans connexion depuis 90 jours.',
		items: 'Comptes à privilèges sans connexion depuis 90 jours',
		action: 'Voir les utilisateurs'
	},
	devices_laps: {
		title: 'LAPS sur les ordinateurs',
		risk: 'Le même mot de passe d’administrateur local sur plusieurs postes permet de passer de l’un à l’autre.',
		fix: 'Activez LAPS pour Windows et Linux : l’agent change le mot de passe local de chaque ordinateur.',
		items: 'Ordinateurs sans LAPS',
		action: 'Ouvrir LAPS'
	},
	devices_stale: {
		title: 'Ordinateurs sans nouvelles',
		risk: 'Un ordinateur qui ne contacte plus la console ne reçoit plus les politiques ni les révocations.',
		fix: 'Vérifiez l’agent, ou supprimez l’ordinateur s’il n’existe plus (son compte d’ordinateur est supprimé avec lui).',
		items: 'Ordinateurs sans nouvelles depuis 30 jours',
		action: 'Voir les ordinateurs'
	},
	devices_outdated: {
		title: 'Agents à mettre à jour',
		risk: 'Un agent plus ancien que la console n’applique pas les dernières protections.',
		fix: 'Mettez à jour le paquet libreds-agent (dépôt APT, MSI de la console).',
		items: 'Ordinateurs avec un agent ancien',
		action: 'Voir les ordinateurs'
	},
	ssh_password: {
		title: 'Connexion SSH par mot de passe',
		risk: 'Un serveur qui accepte les mots de passe en SSH s’expose aux essais en masse.',
		fix: 'Utilisez les certificats SSH ou les clés, puis passez PasswordAuthentication à no dans sshd.',
		items: 'Serveurs qui acceptent un mot de passe',
		action: 'Ouvrir l’autorité SSH'
	},
	replica: {
		title: 'Contrôleur de domaine de secours',
		risk: 'Avec un seul contrôleur, sa panne arrête toutes les connexions et sa perte oblige à restaurer une sauvegarde.',
		fix: 'Ajoutez un réplica, de préférence sur un autre hôte physique.',
		action: 'Voir les contrôleurs'
	},
	console_update: {
		title: 'Version de la console',
		risk: 'Une version ancienne ne contient pas les derniers correctifs de sécurité.',
		fix: 'Installez la dernière version depuis la page Mises à jour.',
		action: 'Ouvrir les mises à jour'
	},
	controllers_outdated: {
		title: 'Versions des contrôleurs',
		risk: 'Un contrôleur plus ancien que la console n’a pas les derniers correctifs du compagnon.',
		fix: 'Mettez à jour les contrôleurs depuis la page Mises à jour.',
		items: 'Contrôleurs en retard',
		action: 'Ouvrir les mises à jour'
	},
	controllers_laps: {
		title: 'LAPS sur les contrôleurs',
		risk: 'Le mot de passe root des contrôleurs ne change jamais sans LAPS.',
		fix: 'Activez LAPS pour les contrôleurs de domaine.',
		action: 'Ouvrir LAPS'
	},
	radius_blast: {
		title: 'Message-Authenticator exigé (BlastRADIUS)',
		risk: 'Un client RADIUS qui n’exige pas Message-Authenticator est exposé à l’attaque BlastRADIUS.',
		fix: 'Cochez « Exiger Message-Authenticator » sur chaque client qui le prend en charge.',
		items: 'Clients RADIUS concernés',
		action: 'Ouvrir RADIUS'
	},
	backups: {
		title: 'Sauvegardes',
		risk: 'Sans sauvegarde récente, la perte d’un serveur fait perdre l’annuaire et la configuration.',
		fix: 'Activez les sauvegardes planifiées vers une destination hors du serveur ; il en faut une réussie depuis moins de 7 jours.',
		action: 'Ouvrir les sauvegardes'
	},
	restore_test: {
		title: 'Restauration testée',
		risk: 'Une sauvegarde jamais restaurée peut se révéler inutilisable le jour où elle sert.',
		fix: 'Testez une restauration (libreds backup verify -restore-test) au moins tous les 6 mois.',
		action: 'Ouvrir les sauvegardes'
	},
	log_export: {
		title: 'Export des journaux',
		risk: 'Un journal gardé seulement sur le serveur peut disparaître avec lui, ou être effacé par un attaquant.',
		fix: 'Envoyez le journal d’audit vers Graylog ou un autre serveur GELF.',
		action: 'Ouvrir la supervision'
	},
	audit_chain: {
		title: 'Intégrité du journal d’audit',
		risk: 'Une chaîne d’empreintes non vérifiée ou rompue ne prouve plus que le journal est intact.',
		fix: 'La vérification a lieu chaque jour ; en cas d’anomalie, examinez-la dans la page Conformité.',
		action: 'Ouvrir la conformité'
	},
	smtp: {
		title: 'Envoi d’e-mails',
		risk: 'Sans envoi d’e-mails, les demandes d’élévation et les alertes n’arrivent à personne.',
		fix: 'Configurez le serveur SMTP et envoyez un e-mail de test.',
		action: 'Ouvrir l’envoi d’e-mails'
	}
};

export const itemDetails: Record<string, string> = {
	laps_off: 'LAPS désactivé pour ce système',
	laps_pending: 'mot de passe pas encore changé'
};

function since(iso: unknown): string {
	if (typeof iso !== 'string' || !iso) return 'jamais';
	const days = Math.floor((Date.now() - Date.parse(iso)) / 86_400_000);
	return days <= 0 ? 'aujourd’hui' : days === 1 ? 'hier' : `il y a ${days} jours`;
}

// state describes what the check found, in a short sentence.
export function stateText(c: SecurityCheck): string {
	const d = c.details ?? {};
	if (c.status === 'error') return 'Contrôle impossible : ' + (c.error ?? 'erreur');
	if (c.status === 'not_applicable') {
		if (c.id === 'user_mfa' || c.id === 'sso_require_mfa') return 'Sans objet : le SSO n’est pas activé.';
		if (c.id === 'radius_blast') return 'Sans objet : RADIUS n’est pas activé.';
		if (c.id === 'console_update') return 'Sans objet : la recherche de mises à jour est arrêtée.';
		return 'Sans objet pour l’instant.';
	}
	switch (c.id) {
		case 'sso_require_mfa':
			return c.status === 'pass' ? (d.require_mfa ? 'MFA obligatoire dans le SSO.' : 'Exigé par l’accès conditionnel.') : 'Le second facteur n’est pas exigé.';
		case 'password_policy':
			return `Longueur minimale ${d.min_length ?? 0}, complexité ${d.complexity ? 'exigée' : 'non exigée'}, verrouillage ${
				d.lockout_threshold ? `après ${d.lockout_threshold} essais` : 'désactivé'
			}.`;
		case 'admin_count':
			return `${d.count ?? c.affected} compte(s) à privilèges (${d.max ?? 5} au plus).`;
		case 'replica':
			return `${d.controllers ?? 0} contrôleur(s) actif(s).`;
		case 'console_update':
			return c.status === 'pass' ? `Version ${d.current ?? ''} à jour.` : `Version ${d.current ?? ''} installée, ${d.latest ?? ''} disponible.`;
		case 'controllers_laps':
			return c.status === 'pass' ? 'Activé.' : 'Désactivé.';
		case 'backups':
			return !d.enabled ? 'Sauvegardes planifiées désactivées.' : `Dernière sauvegarde réussie : ${since(d.last_ok)}.`;
		case 'restore_test':
			return `Dernier test de restauration : ${since(d.last_test)}.`;
		case 'log_export':
			return !d.enabled ? 'Export GELF arrêté.' : d.audit ? 'Journal d’audit exporté.' : 'Le journal d’audit n’est pas dans les flux exportés.';
		case 'audit_chain':
			return !d.verified_at ? 'Jamais vérifiée.' : `${d.ok ? 'Intègre' : 'Anomalies trouvées'}, vérifiée ${since(d.verified_at)}.`;
		case 'smtp':
			return d.status === 'ok' ? 'Dernier envoi réussi.' : d.status === 'failed' ? 'Le dernier envoi a échoué.' : 'Pas configuré ou pas testé.';
	}
	if (c.total > 0) return c.affected === 0 ? `Aucun sur ${c.total}.` : `${c.affected} sur ${c.total}.`;
	return c.status === 'pass' ? 'Conforme.' : 'Non conforme.';
}
