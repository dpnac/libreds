<script lang="ts">
	import { onMount } from 'svelte';
	import { api, ApiError, type AppPassword, type UserMFA, type UserSession, type DirGroup, type DirOU, type DirUser, type ImportResult, type UserTemplate } from '#lib/api.ts';
	import { appExpiries, appUsageLabel, appUsages, formatDate, relative } from '#lib/i18n.ts';
	import { auth, can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';
	import { byDN, aliasesDiffer, dirErrorText, parseAliases, isSystem, importError, ouPath, ouTree, rdnValue, sameDN, userInitials, userStatus } from '#lib/directory.ts';
	import Modal from '#lib/components/Modal.svelte';
	import UserSmartCards from './UserSmartCards.svelte';
	import UserPasskeys from './UserPasskeys.svelte';
	import UserAttributes from './UserAttributes.svelte';
	import SSHKeys from '#lib/components/SSHKeys.svelte';

	let users = $state<DirUser[]>([]);
	let groups = $state<DirGroup[]>([]);
	let ous = $state<DirOU[]>([]);
	let templates = $state<UserTemplate[]>([]);
	let loaded = $state(false);
	let notReady = $state(false);
	let error = $state('');

	let filter = $state<'all' | 'enabled' | 'disabled' | 'attention'>('all');
	let query = $state('');
	let showBuiltin = $state(false);
	let selectedId = $state<string | null>(null);
	let detailsOf = $state<DirUser | null>(null);

	const org = $derived(auth.session?.organization);
	const base = $derived(org ? org.ad_domain.split('.').map((p) => 'DC=' + p).join(',') : '');
	const groupMap = $derived(byDN(groups));
	const selected = $derived(users.find((u) => u.id === selectedId) ?? null);
	const tree = $derived(ouTree(ous, base));
	const groupName = (dn: string) => groupMap.get(dn.toLowerCase())?.name ?? rdnValue(dn);

	async function load() {
		try {
			const [u, g, o] = await Promise.all([
				api<{ users: DirUser[] }>('GET', '/users'),
				api<{ groups: DirGroup[] }>('GET', '/groups'),
				api<{ ous: DirOU[] }>('GET', '/ous')
			]);
			users = u.users;
			groups = g.groups;
			ous = o.ous;
			notReady = false;
			error = '';
		} catch (e) {
			if (e instanceof ApiError && e.code === 'directory_not_ready') notReady = true;
			else error = dirErrorText(e);
		} finally {
			loaded = true;
		}
	}

	async function loadTemplates() {
		templates = (await api<{ templates: UserTemplate[] }>('GET', '/user-templates').catch(() => ({ templates: [] }))).templates;
	}

	onMount(() => {
		load();
		loadTemplates();
	});

	const visible = $derived(users.filter((u) => showBuiltin || !isSystem(u)));
	const counts = $derived({
		all: visible.length,
		enabled: visible.filter((u) => u.enabled).length,
		disabled: visible.filter((u) => !u.enabled).length,
		attention: visible.filter((u) => u.enabled && (u.locked || u.must_change_password)).length
	});
	const shown = $derived(
		visible.filter((u) => {
			if (filter === 'enabled' && !u.enabled) return false;
			if (filter === 'disabled' && u.enabled) return false;
			if (filter === 'attention' && !(u.enabled && (u.locked || u.must_change_password))) return false;
			const q = query.trim().toLowerCase();
			return !q || [u.display_name, u.login, u.mail, ...(u.aliases ?? []), u.department, u.title].some((v) => v?.toLowerCase().includes(q));
		})
	);
	const pills: [typeof filter, string][] = [
		['all', 'Tous'],
		['enabled', 'Actifs'],
		['disabled', 'Désactivés'],
		['attention', 'À traiter']
	];

	// One-time secrets (new account, password reset).
	let secret = $state<{ title: string; login: string; mail?: string; password: string; service?: boolean } | null>(null);
	let copied = $state(false);
	async function copy(text: string) {
		await navigator.clipboard.writeText(text);
		copied = true;
	}

	// ------------------------------------------------------------ creation
	let creating = $state(false);
	let cGiven = $state('');
	let cFamily = $state('');
	let cTemplate = $state('');
	let cGroup = $state('');
	let cOU = $state('');
	let cTitle = $state('');
	let cDepartment = $state('');
	let cError = $state('');
	let cBusy = $state(false);
	let proposal = $state<{ login: string; mail: string } | null>(null);
	let proposalTimer: ReturnType<typeof setTimeout>;

	function openCreate() {
		cGiven = cFamily = cTemplate = cGroup = cTitle = cDepartment = cError = '';
		cOU = '';
		proposal = null;
		creating = true;
	}

	function propose() {
		cError = '';
		clearTimeout(proposalTimer);
		const g = cGiven.trim();
		const f = cFamily.trim();
		if (!g || !f) {
			proposal = null;
			return;
		}
		proposalTimer = setTimeout(async () => {
			try {
				proposal = await api('GET', `/users/proposal?given_name=${encodeURIComponent(g)}&family_name=${encodeURIComponent(f)}`);
			} catch {
				proposal = null;
			}
		}, 300);
	}

	function applyTemplate() {
		const t = templates.find((x) => String(x.id) === cTemplate);
		if (!t) return;
		if (t.ou) cOU = t.ou;
		if (t.title) cTitle = t.title;
		if (t.department) cDepartment = t.department;
	}

	async function create(e: SubmitEvent) {
		e.preventDefault();
		cError = '';
		if (!cGiven.trim() || !cFamily.trim()) {
			cError = 'Prénom et nom sont obligatoires.';
			return;
		}
		cBusy = true;
		try {
			const r = await api<{ user: DirUser; password: string; warning?: string }>('POST', '/users', {
				given_name: cGiven,
				family_name: cFamily,
				template: cTemplate ? Number(cTemplate) : null,
				groups: cGroup ? [cGroup] : [],
				ou: cOU,
				title: cTitle,
				department: cDepartment
			});
			creating = false;
			secret = { title: 'Compte créé', login: r.user.login, mail: r.user.mail, password: r.password, service: r.user.service_account };
			copied = false;
			toast(`${r.user.login} créé · boîte ${r.user.mail}`);
			if (r.warning) error = `Compte créé, mais : ${r.warning}`;
			await load();
			selectedId = r.user.id;
		} catch (err) {
			cError = dirErrorText(err);
		} finally {
			cBusy = false;
		}
	}

	// ------------------------------------------------------------- actions
	let actionError = $state('');
	async function act(fn: () => Promise<unknown>, done?: string) {
		actionError = '';
		try {
			await fn();
			if (done) toast(done);
			await load();
		} catch (err) {
			actionError = dirErrorText(err);
		}
	}

	const resetPassword = (u: DirUser) =>
		window.confirm(
			u.service_account
				? `Générer un nouveau mot de passe pour ${u.login} ? Compte de service : il est actif tout de suite, sans changement demandé. Pensez à le reporter dans l’application qui l’utilise.`
				: `Générer un mot de passe temporaire pour ${u.login} ? Il devra le changer à la prochaine connexion.`
		) &&
		act(async () => {
			// After a compromise, application passwords created by whoever had
			// the account would keep working: offer to revoke them.
			const n = selectedId === u.id ? appPasswords.length : 0;
			const revoke = n > 0 && window.confirm(`Révoquer aussi ses ${n} mot${n > 1 ? 's' : ''} de passe d’application ? (conseillé si le compte a pu être utilisé par un tiers)`);
			const r = await api<{ password: string }>('POST', `/users/${u.id}/password`, { revoke_app_passwords: revoke });
			if (revoke) await loadAppPasswords(u.id);
			secret = { title: u.service_account ? 'Nouveau mot de passe' : 'Mot de passe temporaire', login: u.login, password: r.password, service: u.service_account };
			copied = false;
		});
	const unlock = (u: DirUser) => act(() => api('POST', `/users/${u.id}/unlock`), `${u.login} déverrouillé`);
	const toggleEnabled = (u: DirUser) =>
		(u.enabled ? window.confirm(`Désactiver ${u.login} ? Il ne pourra plus se connecter.`) : true) &&
		act(() => api('PATCH', `/users/${u.id}`, { enabled: !u.enabled }), u.enabled ? `${u.login} désactivé dans l’AD` : `${u.login} réactivé`);
	const remove = (u: DirUser) =>
		window.confirm(
			`Supprimer le compte ${u.login} ? Il part dans la corbeille, d’où il reste restaurable avec ses attributs et ses groupes (avec un nouveau mot de passe). Pour un départ, préférez « Départ… ».`
		) &&
		act(async () => {
			await api('DELETE', `/users/${u.id}`);
			selectedId = null;
		}, `${u.login} supprimé`);
	const addToGroup = (u: DirUser, dn: string) =>
		dn && act(() => api('POST', `/groups/${groupMap.get(dn.toLowerCase())!.id}/members`, { add: [u.dn] }), `${u.login} ajouté à ${groupName(dn)}`);
	const removeFromGroup = (u: DirUser, dn: string) =>
		act(() => api('POST', `/groups/${groupMap.get(dn.toLowerCase())!.id}/members`, { remove: [u.dn] }), `${u.login} retiré de ${groupName(dn)}`);

	// Edit.
	let edAliases = $state('');
	let sentAliases: string[] = [];
	let editing = $state<DirUser | null>(null);
	let ed = $state({
		given_name: '',
		family_name: '',
		display_name: '',
		mail: '',
		title: '',
		department: '',
		company: '',
		office: '',
		city: '',
		country: '',
		employee_type: '',
		phone: '',
		mobile: '',
		description: ''
	});
	let edError = $state('');
	// Expiry: a password that never expires, and the account's last day.
	let edNever = $state(false);
	let edLastDay = $state('');
	// The directory stores when the account stops working: the start of the
	// day after its last day.
	function lastDay(expires?: string): string {
		if (!expires) return '';
		const d = new Date(new Date(expires).getTime() - 1);
		return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
	}
	function openEdit(u: DirUser) {
		edNever = u.password_never_expires;
		edLastDay = lastDay(u.expires);
		ed = {
			given_name: u.given_name,
			family_name: u.family_name,
			display_name: u.display_name,
			mail: u.mail,
			title: u.title,
			department: u.department,
			company: u.company ?? '',
			office: u.office ?? '',
			city: u.city ?? '',
			country: u.country ?? '',
			employee_type: u.employee_type ?? '',
			phone: u.phone,
			mobile: u.mobile,
			description: u.description
		};
		edAliases = (u.aliases ?? []).join('\n');
		edError = '';
		editing = u;
	}
	async function saveEdit(e: SubmitEvent) {
		e.preventDefault();
		try {
			const body: Record<string, unknown> = { ...ed };
			// Only sent when changed: on an administrator's account they need
			// the right to manage administrators.
			if (edNever !== editing!.password_never_expires) body.password_never_expires = edNever;
			if (edLastDay !== lastDay(editing!.expires)) body.account_expires = edLastDay;
			sentAliases = parseAliases(edAliases);
			if (aliasesDiffer(sentAliases, editing!.aliases ?? [])) body.aliases = sentAliases;
			await api('PATCH', `/users/${editing!.id}`, body);
			toast(`${editing!.login} modifié`);
			editing = null;
			await load();
		} catch (err) {
			edError = dirErrorText(err, { aliases: sentAliases });
		}
	}

	// Move.
	let moving = $state<DirUser | null>(null);
	let moveTo = $state('');
	let moveError = $state('');
	async function saveMove(e: SubmitEvent) {
		e.preventDefault();
		try {
			await api('POST', `/users/${moving!.id}/move`, { ou: moveTo });
			toast(`${moving!.login} déplacé dans ${ouPath(moveTo, base)}`);
			moving = null;
			await load();
		} catch (err) {
			moveError = dirErrorText(err);
		}
	}

	// Departure.
	let leaving = $state<DirUser | null>(null);
	let offDisable = $state(true);
	let offGroups = $state(true);
	let offApp = $state(true);
	let offSessions = $state(true);
	let offError = $state('');
	function openOffboard(u: DirUser) {
		leaving = u;
		offDisable = offGroups = offApp = offSessions = true;
		offError = '';
	}
	async function offboard(e: SubmitEvent) {
		e.preventDefault();
		try {
			const r = await api<{ actions: number }>('POST', `/users/${leaving!.id}/offboard`, {
				disable: offDisable,
				remove_groups: offGroups,
				revoke_app_passwords: offApp,
				revoke_sessions: ssoOn && offSessions
			});
			toast(`Départ de ${leaving!.login} traité (${r.actions} action${r.actions > 1 ? 's' : ''})`);
			const id = leaving!.id;
			leaving = null;
			await load();
			if (selectedId === id) await Promise.all([loadAppPasswords(id), loadSSO(id)]);
		} catch (err) {
			offError = dirErrorText(err);
		}
	}

	// ------------------------------------------------- single sign-on
	// Second factor and sign-in sessions of the user (Mon espace, apps).
	let ssoOn = $state(false);
	let userMFA = $state<UserMFA | null>(null);
	let userSessions = $state<UserSession[]>([]);
	async function loadSSO(id: string) {
		try {
			const r = await api<{ mfa: UserMFA; sessions: UserSession[] | null }>('GET', `/users/${id}/sso`);
			ssoOn = true;
			if (selectedId === id) {
				userMFA = r.mfa;
				userSessions = r.sessions ?? [];
			}
		} catch (err) {
			if (err instanceof ApiError && err.code === 'sso_disabled') ssoOn = false;
			else if (selectedId === id) actionError = dirErrorText(err);
		}
	}
	$effect(() => {
		const id = selectedId;
		userMFA = null;
		userSessions = [];
		if (id) loadSSO(id);
	});
	async function revokeSSOSessions(u: DirUser) {
		if (!window.confirm(`Fermer toutes les sessions SSO de ${u.login} ? Les applications lui redemanderont de se connecter.`)) return;
		try {
			const r = await api<{ revoked: number }>('DELETE', `/users/${u.id}/sso/sessions`);
			toast(`${r.revoked} session${r.revoked > 1 ? 's' : ''} fermée${r.revoked > 1 ? 's' : ''}`);
			await loadSSO(u.id);
		} catch (err) {
			actionError = dirErrorText(err);
		}
	}
	async function resetSSOMFA(u: DirUser) {
		if (!window.confirm(`Réinitialiser la double authentification de ${u.login} ? Il devra configurer une nouvelle application à sa prochaine connexion.`)) return;
		try {
			await api('DELETE', `/users/${u.id}/sso/mfa`);
			toast(`Double authentification de ${u.login} réinitialisée`);
			await loadSSO(u.id);
		} catch (err) {
			actionError = dirErrorText(err);
		}
	}

	// ------------------------------------------------- application passwords
	// Secrets for mail clients and agents (IMAP, SMTP…): never the
	// directory password, shown once, revocable one by one.
	let appPasswords = $state<AppPassword[]>([]);
	let apError = $state('');
	async function loadAppPasswords(id: string) {
		apError = '';
		try {
			const r = await api<{ app_passwords: AppPassword[] | null }>('GET', `/users/${id}/app-passwords`);
			if (selectedId === id) appPasswords = r.app_passwords ?? [];
		} catch (err) {
			if (selectedId === id) apError = dirErrorText(err);
		}
	}
	$effect(() => {
		const id = selectedId;
		appPasswords = [];
		apError = '';
		if (id) loadAppPasswords(id);
	});

	let apFor = $state<DirUser | null>(null);
	let apName = $state('');
	let apUsages = $state<string[]>(['imap', 'smtp']);
	let apNets = $state('');
	let apExpiry = $state(0);
	let apFormError = $state('');
	let apSecret = $state<{ login: string; mail: string; name: string; usages: string[]; password: string } | null>(null);
	function openAppPassword(u: DirUser) {
		apFor = u;
		apName = '';
		apUsages = ['imap', 'smtp'];
		apNets = '';
		apExpiry = 0;
		apFormError = '';
	}
	async function createAppPassword(e: SubmitEvent) {
		e.preventDefault();
		apFormError = '';
		const u = apFor!;
		try {
			const r = await api<{ app_password: AppPassword; password: string }>('POST', `/users/${u.id}/app-passwords`, {
				name: apName.trim(),
				usages: apUsages,
				allowed_networks: apNets.split(/[\s,;]+/).filter(Boolean),
				expires_in_days: apExpiry
			});
			apSecret = { login: u.login, mail: u.mail, name: r.app_password.name, usages: r.app_password.usages, password: r.password };
			copied = false;
			apFor = null;
			await loadAppPasswords(u.id);
		} catch (err) {
			apFormError = dirErrorText(err);
		}
	}
	async function revokeAppPassword(u: DirUser, p: AppPassword) {
		if (!window.confirm(`Révoquer « ${p.name} » ? Les appareils et agents qui l’utilisent ne pourront plus se connecter.`)) return;
		try {
			await api('DELETE', `/users/${u.id}/app-passwords/${p.id}`);
			toast(`« ${p.name} » révoqué`);
			await loadAppPasswords(u.id);
		} catch (err) {
			apError = dirErrorText(err);
		}
	}
	const day = (iso: string) => new Date(iso).toLocaleDateString('fr-FR');
	function apUse(p: AppPassword): string {
		if (!p.last_used_at) return 'jamais utilisé';
		const where = [p.last_used_service ? appUsageLabel(p.last_used_service) : '', p.last_used_ip ?? ''].filter(Boolean).join(', ');
		return `utilisé ${relative(p.last_used_at)}${where ? ` (${where})` : ''}`;
	}
	function apExpiryText(p: AppPassword): [string, string] {
		if (!p.expires_at) return ['sans expiration', ''];
		const left = (new Date(p.expires_at).getTime() - Date.now()) / 86400000;
		if (left <= 0) return [`expiré le ${day(p.expires_at)}`, 'bad'];
		return [`expire le ${day(p.expires_at)}`, left <= 14 ? 'warn' : ''];
	}

	// ---------------------------------------------------------- CSV import
	let importing = $state(false);
	let csv = $state('');
	let iTemplate = $state('');
	let iError = $state('');
	let iBusy = $state(false);
	let results = $state<ImportResult[] | null>(null);
	async function runImport(e: SubmitEvent) {
		e.preventDefault();
		iError = '';
		iBusy = true;
		try {
			const r = await api<{ results: ImportResult[] }>('POST', '/users/import', { csv, template: iTemplate ? Number(iTemplate) : null });
			results = r.results;
			copied = false;
			const ok = r.results.filter((x) => x.login).length;
			toast(`${ok} compte${ok > 1 ? 's' : ''} créé${ok > 1 ? 's' : ''}`);
			await load();
		} catch (err) {
			iError = err instanceof ApiError && err.code === 'validation_failed' ? 'Aucune ligne valide (format : prenom;nom;ou).' : dirErrorText(err);
		} finally {
			iBusy = false;
		}
	}
	const resultsCSV = () =>
		'identifiant;email;mot_de_passe_temporaire\n' +
		(results ?? []).filter((r) => r.login).map((r) => `${r.login};${r.mail};${r.password}`).join('\n');

	// ----------------------------------------------------------- templates
	let managingTemplates = $state(false);
	let tEdit = $state<{ id: number | null; name: string; description: string; ou: string; groups: string[]; title: string; department: string } | null>(null);
	let tError = $state('');
	const newTemplate = () => (tEdit = { id: null, name: '', description: '', ou: '', groups: [], title: '', department: '' });
	async function saveTemplate(e: SubmitEvent) {
		e.preventDefault();
		tError = '';
		try {
			const body = { ...tEdit!, id: undefined };
			if (tEdit!.id) await api('PUT', `/user-templates/${tEdit!.id}`, body);
			else await api('POST', '/user-templates', body);
			toast(`Modèle « ${tEdit!.name} » enregistré`);
			tEdit = null;
			await loadTemplates();
		} catch (err) {
			tError = dirErrorText(err);
		}
	}
	async function deleteTemplate(t: UserTemplate) {
		if (!window.confirm(`Supprimer le modèle « ${t.name} » ?`)) return;
		try {
			await api('DELETE', `/user-templates/${t.id}`);
			await loadTemplates();
		} catch (err) {
			tError = dirErrorText(err);
		}
	}

	const securityGroups = $derived(groups.filter((g) => (!isSystem(g) || g.name === 'Domain Admins') && !g.auto_membership));
	const templateGroups = $derived(templates.find((x) => String(x.id) === cTemplate)?.groups ?? []);

	// On narrow screens the detail panel sits below the list: bring it into view.
	function select(u: DirUser) {
		selectedId = u.id;
		actionError = '';
		if (window.innerWidth < 900) setTimeout(() => document.querySelector('.detail')?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 50);
	}
	const ouOptions = $derived(tree.filter((x) => !x.ou.container || x.ou.name === 'Users'));
</script>

<svelte:head><title>Utilisateurs — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<h1>Utilisateurs</h1>
		<p>{counts.all} comptes de l’annuaire {org?.ad_domain ?? ''}.</p>
	</div>
	{#if !notReady && loaded}
		<div class="row">
			<button type="button" class="btn" onclick={() => (managingTemplates = true)}>Modèles</button>
			{#if can('users.write')}
				<button type="button" class="btn" onclick={() => ((importing = true), (results = null), (csv = ''), (iError = ''))}>Importer CSV</button>
				<button type="button" class="btnp" onclick={openCreate}>+ Nouvel utilisateur</button>
			{/if}
		</div>
	{/if}
</div>

{#if notReady}
	<div class="alert info">Le domaine n’est pas encore installé. Rendez-vous sur <a href="/controllers">Contrôleurs de domaine</a> pour créer le domaine.</div>
{/if}
{#if error}<div class="alert error">{error}</div>{/if}

{#if loaded && !notReady}
	<div class="row tools">
		<div class="pills" role="tablist">
			{#each pills as [k, label] (k)}
				<button type="button" role="tab" aria-selected={filter === k} class="pill" class:on={filter === k} onclick={() => (filter = k)}>{label} · {counts[k]}</button>
			{/each}
		</div>
		<input class="inp search" type="search" placeholder="Rechercher un nom, un identifiant, un service…" bind:value={query} aria-label="Rechercher" />
		<label class="row small muted"><input type="checkbox" bind:checked={showBuiltin} /> Comptes intégrés</label>
	</div>

	<div class="row" style="gap: 24px; align-items: flex-start">
		<section class="card" style="flex: 3 1 520px; min-width: 0; overflow-x: auto">
			<table class="t">
				<thead><tr><th>Utilisateur</th><th class="hide-m">Groupes</th><th>Statut</th><th class="hide-m">Connexion</th></tr></thead>
				<tbody>
					{#each shown as u (u.id)}
						{@const [label, cls] = userStatus(u)}
						<tr class="clickable" class:sel={selectedId === u.id} onclick={() => select(u)}>
							<td>
								<div class="row" style="flex-wrap: nowrap; gap: 10px">
									<span class="avatar">{userInitials(u)}</span>
									<div style="min-width: 0">
										<b>{u.display_name || u.login}</b>{#if u.builtin}<span class="chip" style="margin-left: 6px">Intégré</span>{/if}
										<div class="muted small mono">{u.login}</div>
									</div>
								</div>
							</td>
							<td class="hide-m">
								<div class="row" style="gap: 4px">
									{#each (u.member_of ?? []).slice(0, 3) as g (g)}<span class="chip">{groupName(g)}</span>{/each}
									{#if (u.member_of?.length ?? 0) > 3}<span class="muted small">+{u.member_of!.length - 3}</span>{/if}
								</div>
							</td>
							<td><span class="chip {cls}">{label}</span></td>
							<td class="hide-m muted">{u.last_logon ? relative(u.last_logon) : 'jamais'}</td>
						</tr>
					{:else}
						<tr><td colspan="4" class="muted">Aucun utilisateur ne correspond.</td></tr>
					{/each}
				</tbody>
			</table>
		</section>

		{#if selected}
			{@const u = selected}
			{@const [label, cls] = userStatus(u)}
			<section class="card pad stack detail" aria-label="Détail utilisateur">
				<div class="row" style="justify-content: space-between; flex-wrap: nowrap">
					<div class="row" style="flex-wrap: nowrap; gap: 12px">
						<span class="avatar lg">{userInitials(u)}</span>
						<div>
							<h2>{u.display_name || u.login}</h2>
							<div class="muted small">{[u.title, u.department].filter(Boolean).join(' · ') || u.upn}</div>
						</div>
					</div>
					<div class="row" style="flex-wrap: nowrap; gap: 12px">
						<button type="button" class="btn sm" onclick={() => (detailsOf = u)} title="Tous les attributs de l’annuaire">Détails</button>
						<button type="button" class="lnk" onclick={() => (selectedId = null)}>Fermer</button>
					</div>
				</div>
				<div class="row"><span class="chip {cls}">{label}</span>{#if u.builtin}<span class="chip">Compte intégré</span>{/if}{#if u.service_account}<span class="chip" title="OU des comptes de service : pas de connexion SSO, pas de MFA, mot de passe actif dès sa création">Compte de service</span>{/if}{#if u.shared_mailbox}<a class="small" href="/shared-mailboxes">Gérer les accès de la boîte</a>{/if}</div>
				<dl class="kv small">
					<dt>Identifiant</dt><dd class="mono">{u.login}</dd>
					<dt>E-mail</dt><dd>{u.mail || '—'}</dd>
					{#if u.aliases?.length}<dt>Alias</dt><dd>{#each u.aliases as a (a)}<div>{a}</div>{/each}</dd>{/if}
					<dt>UPN</dt><dd class="mono">{u.upn || '—'}</dd>
					<dt>OU</dt><dd>{ouPath(u.ou, base)}</dd>
					<dt>DN</dt><dd class="mono dn">{u.dn}</dd>
					{#if u.company || u.employee_type}<dt>Société</dt><dd>{[u.company, u.employee_type].filter(Boolean).join(' · ')}</dd>{/if}
					{#if u.office || u.city || u.country}<dt>Lieu</dt><dd>{[u.office, u.city, u.country].filter(Boolean).join(' · ')}</dd>{/if}
					{#if u.phone || u.mobile}<dt>Téléphone</dt><dd>{[u.phone, u.mobile].filter(Boolean).join(' · ')}</dd>{/if}
					<dt>Mot de passe</dt><dd>{u.must_change_password ? 'à changer à la prochaine connexion' : u.password_last_set ? 'changé ' + relative(u.password_last_set) : '—'}{#if u.password_never_expires}<br /><span class="chip">n’expire jamais</span>{:else if u.password_expires && !u.must_change_password}<br /><span class="muted">expire le {day(u.password_expires)}</span>{/if}</dd>
					{#if u.expires}<dt>Compte</dt><dd>{#if new Date(u.expires).getTime() <= Date.now()}<span class="chip bad">expiré</span>{:else}actif jusqu’au {day(lastDay(u.expires) + 'T12:00:00')} inclus{/if}</dd>{/if}
					<dt>Connexion</dt><dd>{u.last_logon ? relative(u.last_logon) : 'jamais'}</dd>
					<dt>Créé le</dt><dd>{formatDate(u.created)}</dd>
				</dl>

				<div class="stack" style="gap: 8px">
					<b class="small">Groupes</b>
					<div class="row" style="gap: 6px">
						{#each u.member_of ?? [] as g (g)}
							<span class="chip gchip">{groupName(g)}{#if can('groups.write') && !groupMap.get(g.toLowerCase())?.auto_membership}<button type="button" class="x" aria-label="Retirer de {groupName(g)}" onclick={() => removeFromGroup(u, g)}>✕</button>{/if}</span>
						{:else}<span class="muted small">Aucun groupe (hors Domain Users).</span>{/each}
					</div>
					{#if can('groups.write')}
						<select class="inp" aria-label="Ajouter à un groupe" onchange={(e) => { addToGroup(u, e.currentTarget.value); e.currentTarget.value = ''; }}>
							<option value="">Ajouter à un groupe…</option>
							{#each groups.filter((g) => !g.auto_membership && !(u.member_of ?? []).some((m) => sameDN(m, g.dn)) && (!isSystem(g) || showBuiltin)) as g (g.id)}<option value={g.dn}>{g.name}</option>{/each}
						</select>
					{/if}
				</div>

				{#if !u.shared_mailbox}
				<div class="stack" style="gap: 8px">
					<div class="row" style="justify-content: space-between">
						<b class="small">Mots de passe d’application</b>
						{#if can('users.password') && !u.builtin}<button type="button" class="btn sm" onclick={() => openAppPassword(u)}>Nouveau</button>{/if}
					</div>
					{#each appPasswords as p (p.id)}
						{@const [exp, expCls] = apExpiryText(p)}
						<div class="apw">
							<div class="apw-main">
								<div><b>{p.name}</b> <span class="muted small">{p.usages.map(appUsageLabel).join(' · ')}</span></div>
								<div class="muted small">
									{apUse(p)} · <span class:warn-t={expCls === 'warn'} class:bad-t={expCls === 'bad'}>{exp}</span>
									{#if p.allowed_networks?.length} · <span class="mono">{p.allowed_networks.join(', ')}</span>{/if}
								</div>
							</div>
							{#if can('users.password')}<button type="button" class="lnk danger-t" onclick={() => revokeAppPassword(u, p)}>Révoquer</button>{/if}
						</div>
					{:else}
						<span class="muted small">Aucun. Pour un client de messagerie ou un agent (IMAP, SMTP…) : il se connecte sans le mot de passe de l’annuaire.</span>
					{/each}
					{#if apError}<div class="alert error">{apError}</div>{/if}
				</div>

				<SSHKeys base={`/users/${u.id}/ssh-keys`} canWrite={can('users.write')} canAdd={can('users.write') && !u.builtin}
					empty="Aucune. Pour une personne ou un agent qui se connecte aux serveurs Linux par clé ; l’accès reste décidé par les règles d’accès." />

				<UserSmartCards user={u} />

				{#if ssoOn && userMFA}
					<div class="stack" style="gap: 8px">
						<b class="small">Authentification unique (SSO)</b>
						<div class="row small" style="gap: 8px">
							{#if userMFA.totp || !userMFA.passkeys}<span class="chip {userMFA.totp ? 'ok' : ''}">{userMFA.console ? 'Double authentification de la console' : userMFA.totp ? 'Application d’authentification' : 'Pas de double authentification'}</span>{/if}
							{#if userMFA.totp}<span class="muted">{userMFA.recovery_codes} code{userMFA.recovery_codes > 1 ? 's' : ''} de secours</span>{/if}
							{#if userMFA.passkeys}<span class="chip ok">{userMFA.passkeys} passkey{userMFA.passkeys > 1 ? 's' : ''}</span>{/if}
						</div>
						{#each userSessions as s (s.id)}
							<div class="muted small">
								{s.app_names?.length ? s.app_names.join(', ') : 'Mon espace'} · {s.ip || '—'} · actif {relative(s.last_seen_at)}
							</div>
						{:else}
							<span class="muted small">Aucune session ouverte.</span>
						{/each}
						<div class="row">
							{#if can('users.password') && userSessions.length}<button type="button" class="btn sm" onclick={() => revokeSSOSessions(u)}>Fermer les sessions</button>{/if}
							{#if can('users.mfa') && userMFA.totp && !userMFA.console}<button type="button" class="btn sm" onclick={() => resetSSOMFA(u)}>Réinitialiser la double authentification</button>{/if}
						</div>
						<UserPasskeys user={u} onchange={() => loadSSO(u.id)} />
					</div>
				{/if}

				{/if}

				<div class="row">
					{#if can('users.write')}<button type="button" class="btn sm" onclick={() => openEdit(u)}>Modifier</button>{/if}
					{#if u.shared_mailbox}
						<!-- A shared mailbox has no usable password and stays disabled. -->
						{#if can('users.write')}<button type="button" class="btn sm danger" onclick={() => remove(u)}>Supprimer</button>{/if}
					{:else}
						{#if can('users.password')}<button type="button" class="btn sm" onclick={() => resetPassword(u)}>Réinitialiser le MDP</button>{/if}
						{#if can('users.password') && u.locked}<button type="button" class="btn sm" onclick={() => unlock(u)}>Déverrouiller</button>{/if}
						{#if can('users.write') && !u.builtin}
							<button type="button" class="btn sm" class:danger={u.enabled} onclick={() => toggleEnabled(u)}>{u.enabled ? 'Désactiver' : 'Réactiver'}</button>
							<button type="button" class="btn sm" onclick={() => ((moving = u), (moveTo = u.ou), (moveError = ''))}>Déplacer</button>
							<button type="button" class="btn sm" onclick={() => openOffboard(u)}>Départ…</button>
							<button type="button" class="btn sm danger" onclick={() => remove(u)}>Supprimer</button>
						{/if}
					{/if}
				</div>
				{#if actionError}<div class="alert error">{actionError}</div>{/if}
			</section>
		{/if}
	</div>
{/if}

{#if detailsOf}
	<UserAttributes user={detailsOf} onclose={() => (detailsOf = null)} />
{/if}

{#if creating}
	<Modal title="Nouvel utilisateur" onclose={() => (creating = false)}>
		<form class="stack" onsubmit={create}>
			<div class="two">
				<label class="field">Prénom<input class="inp" bind:value={cGiven} oninput={propose} autocomplete="off" /></label>
				<label class="field">Nom<input class="inp" bind:value={cFamily} oninput={propose} autocomplete="off" /></label>
			</div>
			<div class="small muted" aria-live="polite">
				{#if proposal}Identifiant : <b class="mono">{proposal.login}</b> · e-mail : <b>{proposal.mail}</b>{:else}L’identifiant et l’adresse e-mail sont générés à partir du prénom et du nom.{/if}
			</div>
			{#if templates.length}
				<label class="field">Modèle de compte
					<select class="inp" bind:value={cTemplate} onchange={applyTemplate}>
						<option value="">Aucun</option>
						{#each templates as t (t.id)}<option value={String(t.id)}>{t.name}</option>{/each}
					</select>
				</label>
			{/if}
			<label class="field">Groupe principal
				<select class="inp" bind:value={cGroup}>
					<option value="">Aucun</option>
					{#each securityGroups as g (g.id)}<option value={g.dn}>{g.name}</option>{/each}
				</select>
			</label>
			{#if templateGroups.length}<div class="small muted">Groupes du modèle : {templateGroups.map(groupName).join(', ')}</div>{/if}
			<label class="field">Unité d’organisation
				<select class="inp" bind:value={cOU}>
					<option value="">Utilisateurs (par défaut)</option>
					{#each ouOptions as { ou, depth } (ou.id)}<option value={ou.dn}>{'\u00a0\u00a0\u00a0'.repeat(depth)}{ou.name}</option>{/each}
				</select>
			</label>
			<div class="two">
				<label class="field">Fonction<input class="inp" bind:value={cTitle} /></label>
				<label class="field">Service<input class="inp" bind:value={cDepartment} /></label>
			</div>
			<p class="muted small" style="margin: 0">Un mot de passe temporaire sera affiché une seule fois ; il devra être changé à la première connexion.</p>
			{#if cError}<div class="alert error">{cError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (creating = false)}>Annuler</button>
				<button type="submit" class="btnp" disabled={cBusy}>Créer</button>
			</div>
		</form>
	</Modal>
{/if}

{#if secret}
	<Modal title={secret.title} onclose={() => ((secret = null), (copied = false))}>
		<div class="stack">
			<dl class="kv small">
				<dt>Identifiant</dt><dd class="mono">{secret.login}</dd>
				{#if secret.mail}<dt>E-mail</dt><dd>{secret.mail}</dd>{/if}
			</dl>
			{#if secret.service}
				<p style="margin: 0">Compte de service : mot de passe actif tout de suite, qui n’expire pas. À reporter dans l’application qui l’utilise ; il ne sera plus affiché :</p>
			{:else}
				<p style="margin: 0">Mot de passe temporaire, à transmettre par un canal sûr. Il ne sera plus affiché :</p>
			{/if}
			<code class="otp">{secret.password}</code>
			<div class="row"><button type="button" class="btn" onclick={() => copy(secret!.password)}>{copied ? 'Copié' : 'Copier'}</button></div>
		</div>
	</Modal>
{/if}

{#if apFor}
	<Modal title="Nouveau mot de passe d’application" onclose={() => (apFor = null)}>
		<form class="stack" onsubmit={createAppPassword}>
			<p class="small" style="margin: 0">
				Pour <b>{apFor.login}</b> : un mot de passe par appareil ou par agent, à utiliser à la place du mot de passe de l’annuaire. Il ne permet
				ni d’ouvrir une session Windows ou Linux, ni de se connecter à la console.
			</p>
			<label class="field">Nom<input class="inp" bind:value={apName} maxlength="64" placeholder="Téléphone, agent de tri…" autocomplete="off" required /></label>
			<fieldset class="field usages">
				<legend>Usages</legend>
				{#each appUsages as x (x.key)}
					<label class="row"><input type="checkbox" value={x.key} bind:group={apUsages} /> {x.label} <span class="muted small">{x.help}</span></label>
				{/each}
			</fieldset>
			<label class="field">Réseaux autorisés
				<textarea class="inp mono" rows="2" bind:value={apNets} placeholder="vide : depuis n’importe où · 192.0.2.10 · 198.51.100.0/24"></textarea>
				<span class="muted small">Adresses ou plages (CIDR) d’où le mot de passe est accepté, une par ligne.</span>
			</label>
			<label class="field">Expiration
				<select class="inp" bind:value={apExpiry}>
					{#each appExpiries as [d, label] (d)}<option value={d}>{label}</option>{/each}
				</select>
			</label>
			{#if apFormError}<div class="alert error">{apFormError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (apFor = null)}>Annuler</button>
				<button type="submit" class="btnp" disabled={!apName.trim() || apUsages.length === 0}>Créer</button>
			</div>
		</form>
	</Modal>
{/if}

{#if apSecret}
	<Modal title="Mot de passe d’application" onclose={() => ((apSecret = null), (copied = false))}>
		<div class="stack">
			<dl class="kv small">
				<dt>Nom</dt><dd>{apSecret.name}</dd>
				<dt>Identifiant</dt><dd class="mono">{apSecret.login}</dd>
				{#if apSecret.mail}<dt>E-mail</dt><dd>{apSecret.mail}</dd>{/if}
				<dt>Usages</dt><dd>{apSecret.usages.map(appUsageLabel).join(' · ')}</dd>
			</dl>
			<p style="margin: 0">
				À saisir comme mot de passe dans le client de messagerie ou l’agent, avec le nom de connexion de la messagerie (en général l’adresse
				e-mail). Il ne sera plus affiché :
			</p>
			<code class="otp apw-secret">{apSecret.password}</code>
			<div class="row"><button type="button" class="btn" onclick={() => copy(apSecret!.password)}>{copied ? 'Copié' : 'Copier'}</button></div>
		</div>
	</Modal>
{/if}

{#if editing}
	<Modal title="Modifier {editing.login}" onclose={() => (editing = null)}>
		<form class="stack" onsubmit={saveEdit}>
			<div class="two">
				<label class="field">Prénom<input class="inp" bind:value={ed.given_name} /></label>
				<label class="field">Nom<input class="inp" bind:value={ed.family_name} /></label>
			</div>
			<label class="field">Nom affiché<input class="inp" bind:value={ed.display_name} /></label>
			<label class="field">E-mail<input class="inp" type="email" bind:value={ed.mail} /></label>
			<label class="field">
				Alias
				<textarea class="inp" rows="2" bind:value={edAliases} placeholder="contact@entreprise.fr" spellcheck="false"></textarea>
				<span class="muted small">Autres adresses qui arrivent dans la même boîte, une par ligne. Chacune doit être libre dans l’annuaire.</span>
			</label>
			<div class="two">
				<label class="field">Fonction<input class="inp" bind:value={ed.title} /></label>
				<label class="field">Service<input class="inp" bind:value={ed.department} /></label>
			</div>
			<div class="two">
				<label class="field">Société<input class="inp" maxlength="64" bind:value={ed.company} /></label>
				<label class="field">Type d’employé<input class="inp" maxlength="64" bind:value={ed.employee_type} placeholder="Salarié, Stagiaire, Prestataire…" /></label>
			</div>
			<div class="three">
				<label class="field">Bureau<input class="inp" maxlength="64" bind:value={ed.office} /></label>
				<label class="field">Ville<input class="inp" maxlength="64" bind:value={ed.city} /></label>
				<label class="field">Pays<input class="inp" maxlength="64" bind:value={ed.country} /></label>
			</div>
			<div class="two">
				<label class="field">Téléphone<input class="inp" type="tel" bind:value={ed.phone} /></label>
				<label class="field">Mobile<input class="inp" type="tel" bind:value={ed.mobile} /></label>
			</div>
			<label class="field">Description<input class="inp" bind:value={ed.description} /></label>
			<fieldset class="box">
				<legend>Expiration</legend>
				<label class="row"><input type="checkbox" bind:checked={edNever} /> Le mot de passe n’expire jamais</label>
				{#if edNever}<span class="muted small">Pour un compte de service : la durée maximale de la <a href="/password-policy">politique de mots de passe</a> ne s’applique plus à ce compte.</span>{/if}
				<label class="field">
					Dernier jour d’activité du compte
					<span class="row" style="flex-wrap: nowrap">
						<input class="inp" type="date" bind:value={edLastDay} />
						{#if edLastDay}<button type="button" class="btn sm" onclick={() => (edLastDay = '')}>Jamais</button>{/if}
					</span>
					<span class="muted small">{edLastDay ? 'Le compte ne permet plus de se connecter à partir du lendemain.' : 'Vide : le compte n’expire jamais.'}</span>
				</label>
			</fieldset>
			{#if edError}<div class="alert error">{edError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (editing = null)}>Annuler</button>
				<button type="submit" class="btnp">Enregistrer</button>
			</div>
		</form>
	</Modal>
{/if}

{#if moving}
	<Modal title="Déplacer {moving.login}" onclose={() => (moving = null)}>
		<form class="stack" onsubmit={saveMove}>
			<label class="field">Unité d’organisation
				<select class="inp" bind:value={moveTo}>
					{#each tree as { ou, depth } (ou.id)}<option value={ou.dn}>{'\u00a0\u00a0\u00a0'.repeat(depth)}{ou.name}</option>{/each}
				</select>
			</label>
			<div class="muted small mono">{moveTo}</div>
			{#if moveError}<div class="alert error">{moveError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (moving = null)}>Annuler</button>
				<button type="submit" class="btnp" disabled={sameDN(moveTo, moving.ou)}>Déplacer</button>
			</div>
		</form>
	</Modal>
{/if}

{#if leaving}
	<Modal title="Départ d’un utilisateur" onclose={() => (leaving = null)}>
		<form class="stack" onsubmit={offboard}>
			<p style="margin: 0">Départ de <b>{leaving.login}</b> : choisissez les actions à appliquer.</p>
			<label class="row"><input type="checkbox" bind:checked={offDisable} /> Désactiver le compte (annuaire, SSO, postes)</label>
			<label class="row"><input type="checkbox" bind:checked={offGroups} /> Retirer de tous les groupes ({leaving.member_of?.length ?? 0})</label>
			<label class="row"><input type="checkbox" bind:checked={offApp} /> Révoquer les mots de passe d’application (messagerie, agents)</label>
			{#if ssoOn}<label class="row"><input type="checkbox" bind:checked={offSessions} /> Fermer les sessions SSO et révoquer les jetons des applications</label>{/if}
			{#if offError}<div class="alert error">{offError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (leaving = null)}>Annuler</button>
				<button type="submit" class="btnp danger-btn" disabled={!offDisable && !offGroups && !offApp && !(ssoOn && offSessions)}>Appliquer le départ</button>
			</div>
		</form>
	</Modal>
{/if}

{#if importing}
	<Modal title="Importer des utilisateurs" onclose={() => (importing = false)}>
		{#if results}
			<div class="stack">
				<p class="small" style="margin: 0">
					{results.filter((r) => r.login).length} compte(s) créé(s), {results.filter((r) => !r.login).length} ligne(s) ignorée(s). Les mots de
					passe temporaires ne seront plus affichés.
				</p>
				<div style="max-height: 320px; overflow: auto">
					<table class="t small">
						<thead><tr><th>Ligne</th><th>Nom</th><th>Résultat</th></tr></thead>
						<tbody>
							{#each results as r (r.line)}
								<tr>
									<td>{r.line}</td>
									<td>{r.name || '—'}</td>
									<td>
										{#if r.login}<span class="mono">{r.login}</span> · <span class="mono">{r.password}</span>{/if}
										{#if r.error}<div class={r.login ? 'muted' : 'err'}>{importError(r.error)}</div>{/if}
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
				<div class="row">
					<button type="button" class="btn" onclick={() => copy(resultsCSV())}>{copied ? 'Copié' : 'Copier (CSV)'}</button>
					<button type="button" class="btnp" onclick={() => (importing = false)}>Terminer</button>
				</div>
			</div>
		{:else}
			<form class="stack" onsubmit={runImport}>
				<label class="field">Coller le CSV (prenom;nom;ou)
					<textarea class="inp mono" rows="8" bind:value={csv} placeholder={'prenom;nom;ou\nJean;Dupont;Comptabilité\nMarie;Martin;'}></textarea>
				</label>
				{#if templates.length}
					<label class="field">Modèle appliqué
						<select class="inp" bind:value={iTemplate}>
							<option value="">Aucun</option>
							{#each templates as t (t.id)}<option value={String(t.id)}>{t.name}</option>{/each}
						</select>
					</label>
				{/if}
				<p class="muted small" style="margin: 0">La colonne OU est facultative : nom d’une unité d’organisation ou son DN. 500 lignes au plus.</p>
				{#if iError}<div class="alert error">{iError}</div>{/if}
				<div class="row" style="justify-content: flex-end">
					<button type="button" class="btn" onclick={() => (importing = false)}>Annuler</button>
					<button type="submit" class="btnp" disabled={iBusy || !csv.trim()}>Importer</button>
				</div>
			</form>
		{/if}
	</Modal>
{/if}

{#if managingTemplates}
	<Modal title="Modèles de comptes" onclose={() => ((managingTemplates = false), (tEdit = null))}>
		{#if tEdit}
			<form class="stack" onsubmit={saveTemplate}>
				<label class="field">Nom<input class="inp" bind:value={tEdit.name} required /></label>
				<label class="field">Description<input class="inp" bind:value={tEdit.description} /></label>
				<label class="field">Unité d’organisation
					<select class="inp" bind:value={tEdit.ou}>
						<option value="">Utilisateurs (par défaut)</option>
						{#each ouOptions as { ou, depth } (ou.id)}<option value={ou.dn}>{'\u00a0\u00a0\u00a0'.repeat(depth)}{ou.name}</option>{/each}
					</select>
				</label>
				<fieldset class="stack" style="border: 0; padding: 0; margin: 0; gap: 4px">
					<legend class="small" style="font-weight: 600; margin-bottom: 4px">Groupes</legend>
					<div class="glist">
						{#each securityGroups as g (g.id)}<label class="row small"><input type="checkbox" value={g.dn} bind:group={tEdit.groups} /> {g.name}</label>{/each}
					</div>
				</fieldset>
				<div class="two">
					<label class="field">Fonction<input class="inp" bind:value={tEdit.title} /></label>
					<label class="field">Service<input class="inp" bind:value={tEdit.department} /></label>
				</div>
				{#if tError}<div class="alert error">{tError}</div>{/if}
				<div class="row" style="justify-content: flex-end">
					<button type="button" class="btn" onclick={() => (tEdit = null)}>Annuler</button>
					<button type="submit" class="btnp">Enregistrer</button>
				</div>
			</form>
		{:else}
			<div class="stack">
				<p class="muted small" style="margin: 0">Un modèle préremplit l’unité d’organisation, les groupes, la fonction et le service des nouveaux comptes.</p>
				{#each templates as t (t.id)}
					<div class="row tpl">
						<div style="flex: 1; min-width: 0">
							<b>{t.name}</b>
							<div class="muted small">
								{t.ou ? ouPath(t.ou, base) : 'Utilisateurs'} · {t.groups.length} groupe(s){t.title ? ' · ' + t.title : ''}
							</div>
						</div>
						{#if can('users.write')}
							<button type="button" class="btn sm" onclick={() => (tEdit = { ...t, groups: [...t.groups] })}>Modifier</button>
							<button type="button" class="btn sm danger" onclick={() => deleteTemplate(t)}>Supprimer</button>
						{/if}
					</div>
				{:else}<p class="muted small" style="margin: 0">Aucun modèle.</p>{/each}
				{#if tError}<div class="alert error">{tError}</div>{/if}
				{#if can('users.write')}<div><button type="button" class="btnp" onclick={newTemplate}>+ Nouveau modèle</button></div>{/if}
			</div>
		{/if}
	</Modal>
{/if}

<style>
	.box { border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; margin: 0; display: grid; gap: 8px; font-size: 13px; }
	.box legend { padding: 0 4px; font-weight: 500; }
	.tools { margin: 18px 0 14px; justify-content: space-between; }
	.apw { display: flex; gap: 10px; align-items: flex-start; justify-content: space-between; border: 1px solid var(--border); border-radius: 8px; padding: 8px 10px; }
	.apw-main { min-width: 0; overflow-wrap: anywhere; }
	.apw-secret { overflow-wrap: anywhere; word-break: break-all; }
	.usages { border: 0; padding: 0; margin: 0; display: grid; gap: 4px; font-size: 13px; }
	.usages legend { padding: 0; margin-bottom: 4px; }
	.danger-t { color: var(--danger); }
	.warn-t { color: var(--warn); }
	.bad-t { color: var(--danger); }
	.pills { display: flex; flex-wrap: wrap; gap: 6px; }
	.pill { font: inherit; font-size: 13px; border: 1px solid var(--border); background: var(--surface); border-radius: 999px; padding: 5px 12px; cursor: pointer; color: var(--text); }
	.pill.on { background: var(--accent-bg); border-color: #c7d2fe; color: var(--link); font-weight: 600; }
	.search { flex: 1 1 240px; max-width: 360px; }
	.detail { flex: 2 1 320px; min-width: 0; }
	.avatar.lg { width: 44px; height: 44px; font-size: 15px; }
	.kv { display: grid; grid-template-columns: max-content 1fr; gap: 6px 14px; margin: 0; }
	.kv dt { color: var(--muted); }
	.kv dd { margin: 0; min-width: 0; }
	.dn { font-size: 11px; word-break: break-all; }
	.gchip { display: inline-flex; align-items: center; gap: 4px; }
	.x { border: 0; background: none; cursor: pointer; color: var(--muted); padding: 0 0 0 2px; font-size: 11px; }
	.x:hover { color: var(--danger); }
	.two { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
	.three { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 12px; }
	.otp { font-size: 20px; background: #f9fafb; border: 1px solid var(--line); border-radius: 8px; padding: 12px; text-align: center; letter-spacing: .06em; }
	.danger-btn { background: var(--danger); }
	.glist { max-height: 160px; overflow: auto; display: flex; flex-direction: column; gap: 4px; }
	.tpl { border-bottom: 1px solid var(--line); padding-bottom: 10px; flex-wrap: nowrap; }
	.err { color: var(--danger); }
	@media (max-width: 560px) { .two, .three { grid-template-columns: 1fr; } }
</style>
