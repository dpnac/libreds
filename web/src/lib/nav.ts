// Console navigation (from the reference mock-up). Items whose section is
// not built yet lead to a page naming the phase that delivers it.

export interface NavItem {
	path: string;
	label: string;
	// Phase of the roadmap that delivers the page; 1 = available now.
	phase: number;
	perm?: string;
}

export interface NavGroup {
	label: string;
	items: NavItem[];
}

export const phases: Record<number, string> = {
	2: 'Annuaire (connecteur Samba AD, utilisateurs, groupes, OU, DNS)',
	3: 'SSO (Ory Hydra, clients OIDC, comptes de service, self-service)',
	4: 'Appareils (agent, enrôlement, inventaire, sudo AD, certificats)',
	5: 'Sécurité avancée (accès conditionnel, élévation temporaire, LAPS, passkeys)',
	6: 'Exploitation (supervision avancée, sauvegardes, webhooks, mises à jour)'
};

export const nav: NavGroup[] = [
	{
		label: 'Général',
		items: [
			{ path: '/', label: 'Vue d’ensemble', phase: 1 },
			{ path: '/security-score', label: 'Score de sécurité', phase: 1, perm: 'system.read' }
		]
	},
	{
		label: 'Identités',
		items: [
			{ path: '/users', label: 'Utilisateurs', phase: 1, perm: 'users.read' },
			{ path: '/groups', label: 'Groupes', phase: 1, perm: 'users.read' },
			{ path: '/shared-mailboxes', label: 'Boîtes partagées', phase: 1, perm: 'users.read' },
			{ path: '/ous', label: 'Unités d’organisation', phase: 1, perm: 'users.read' },
			{ path: '/recycle-bin', label: 'Corbeille', phase: 1, perm: 'users.read' }
		]
	},
	{
		label: 'Appareils',
		items: [
			{ path: '/devices', label: 'Ordinateurs', phase: 1, perm: 'devices.read' },
			{ path: '/device-groups', label: 'Groupes d’appareils', phase: 4 },
			{ path: '/apps', label: 'Applications', phase: 4 },
			{ path: '/shares', label: 'Partages & imprimantes', phase: 4 },
			{ path: '/laps', label: 'Administrateurs locaux (LAPS)', phase: 1, perm: 'devices.read' }
		]
	},
	{
		label: 'Politiques',
		items: [
			{ path: '/conditional-access', label: 'Accès conditionnel', phase: 1, perm: 'sso.read' },
			{ path: '/hbac', label: 'Règles d’accès (HBAC)', phase: 1, perm: 'devices.read' },
			{ path: '/sudo', label: 'Règles sudo', phase: 1, perm: 'devices.read' },
			{ path: '/elevation', label: 'Élévation temporaire', phase: 1, perm: 'devices.read' },
			{ path: '/command-groups', label: 'Groupes de commandes', phase: 4 },
			{ path: '/auto-membership', label: 'Adhésion automatique', phase: 1, perm: 'users.read' },
			{ path: '/password-policy', label: 'Mots de passe', phase: 1, perm: 'users.read' }
		]
	},
	{
		label: 'Authentification',
		items: [
			{ path: '/app-passwords', label: 'Mots de passe d’application', phase: 1, perm: 'users.read' },
			{ path: '/ssh', label: 'Autorité SSH', phase: 1, perm: 'devices.read' },
			{ path: '/smartcards', label: 'Cartes à puce', phase: 1, perm: 'smartcards.read' },
			{ path: '/radius', label: 'Wi-Fi, VPN & réseau (RADIUS, TACACS+)', phase: 1, perm: 'devices.read' },
			{ path: '/mfa', label: 'MFA & jetons', phase: 1, perm: 'users.read' },
			{ path: '/certificates', label: 'Certificats', phase: 4 }
		]
	},
	{
		label: 'Infrastructure',
		items: [
			{ path: '/controllers', label: 'Contrôleurs de domaine', phase: 1, perm: 'system.read' },
			{ path: '/dns', label: 'DNS', phase: 1, perm: 'dns.read' },
			{ path: '/sites', label: 'Sites et réplication', phase: 1, perm: 'system.read' },
			{ path: '/endpoints', label: 'Points d’entrée', phase: 1, perm: 'system.read' },
			{ path: '/smtp', label: 'Envoi d’e-mails', phase: 1, perm: 'system.read' },
			{ path: '/sso', label: 'SSO & applications', phase: 1, perm: 'sso.read' },
			{ path: '/connectors', label: 'Connecteurs', phase: 2 }
		]
	},
	{
		label: 'Administration',
		items: [
			{ path: '/roles', label: 'Rôles d’administration', phase: 1, perm: 'admins.read' },
			{ path: '/sign-ins', label: 'Journal des connexions', phase: 1, perm: 'audit.read' },
			{ path: '/monitoring', label: 'Supervision', phase: 1, perm: 'system.read' },
			{ path: '/backups', label: 'Sauvegardes', phase: 1, perm: 'system.read' },
			{ path: '/updates', label: 'Mises à jour', phase: 1, perm: 'system.read' },
			{ path: '/api-webhooks', label: 'API & webhooks', phase: 1 },
			{ path: '/branding', label: 'Personnalisation', phase: 1, perm: 'system.read' },
			{ path: '/audit', label: 'Journal d’audit', phase: 1, perm: 'audit.read' },
			{ path: '/compliance', label: 'Conformité (RGPD, NIS2)', phase: 1, perm: 'audit.read' },
			{ path: '/settings', label: 'Paramètres', phase: 1, perm: 'system.read' }
		]
	},
	{
		label: 'Mon compte',
		items: [
			{ path: '/me', label: 'Mon espace', phase: 1 },
			{ path: '/compte#app-passwords', label: 'Mots de passe d’application', phase: 1 },
			{ path: '/compte#elevation', label: 'Demander une élévation', phase: 1 }
		]
	}
];

export function findItem(path: string): NavItem | undefined {
	for (const g of nav) for (const it of g.items) if (it.path === path) return it;
	return undefined;
}
