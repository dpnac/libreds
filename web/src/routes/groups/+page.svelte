<script lang="ts">
	import { onMount } from 'svelte';
	import { api, ApiError, type DirGroup, type DirUser } from '#lib/api.ts';
	import { auth, can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';
	import { byDN, aliasesDiffer, dirErrorText, parseAliases, isSystem, effectiveMembers, ouPath, rdnValue, sameDN } from '#lib/directory.ts';
	import Modal from '#lib/components/Modal.svelte';

	let groups = $state<DirGroup[]>([]);
	let users = $state<DirUser[]>([]);
	let loaded = $state(false);
	let notReady = $state(false);
	let error = $state('');
	let query = $state('');
	let showBuiltin = $state(false);
	let filter = $state<'all' | 'security' | 'distribution' | 'empty'>('all');

	const org = $derived(auth.session?.organization);
	const base = $derived(org ? org.ad_domain.split('.').map((p) => 'DC=' + p).join(',') : '');
	const groupMap = $derived(byDN(groups));
	const userMap = $derived(byDN(users));
	const canWrite = $derived(can('groups.write'));

	const memberLabel = (dn: string) => userMap.get(dn.toLowerCase())?.login ?? groupMap.get(dn.toLowerCase())?.name ?? rdnValue(dn);

	async function load() {
		try {
			const [g, u] = await Promise.all([api<{ groups: DirGroup[] }>('GET', '/groups'), api<{ users: DirUser[] }>('GET', '/users')]);
			groups = g.groups;
			users = u.users;
			notReady = false;
			error = '';
		} catch (e) {
			if (e instanceof ApiError && e.code === 'directory_not_ready') notReady = true;
			else error = dirErrorText(e);
		} finally {
			loaded = true;
		}
	}
	onMount(async () => {
		await load();
		// Reached by /groups?id=<GUID> (Adhésion automatique).
		const id = new URLSearchParams(location.search).get('id')?.toLowerCase();
		const g = id ? groups.find((x) => x.id.toLowerCase() === id) : undefined;
		if (g) openManage(g);
	});

	// Groups matching the search and the built-in checkbox, before the type filter.
	const matching = $derived(
		groups
			.filter((g) => {
				if (!showBuiltin && isSystem(g)) return false;
				const q = query.trim().toLowerCase();
				return !q || [g.name, g.description, g.mail, ...(g.aliases ?? [])].some((v) => v?.toLowerCase().includes(q));
			})
			.sort((a, b) => a.name.localeCompare(b.name, 'fr', { sensitivity: 'base' }))
	);
	const isEmpty = (g: DirGroup) => effectiveMembers(g, groupMap).size === 0;
	const counts = $derived({
		all: matching.length,
		security: matching.filter((g) => g.type !== 'distribution').length,
		distribution: matching.filter((g) => g.type === 'distribution').length,
		empty: matching.filter(isEmpty).length
	});
	const pills: [typeof filter, string][] = [
		['all', 'Tous'],
		['security', 'Sécurité'],
		['distribution', 'Diffusion'],
		['empty', 'Sans membre']
	];
	const shown = $derived(
		matching.filter((g) => {
			if (filter === 'security') return g.type !== 'distribution';
			if (filter === 'distribution') return g.type === 'distribution';
			if (filter === 'empty') return isEmpty(g);
			return true;
		})
	);
	type Section = { key: string; title: string; hint: string; mail: boolean; items: DirGroup[] };
	// One card per kind: the directory's own groups after the organization's.
	const sections = $derived.by(() => {
		const own = shown.filter((g) => !isSystem(g));
		const list: Section[] = [
			{
				key: 'security',
				title: 'Groupes de sécurité',
				hint: 'Droits et accès : applications SSO, règles d’accès, sudo, RADIUS, rôles.',
				mail: false,
				items: own.filter((g) => g.type !== 'distribution')
			},
			{
				key: 'distribution',
				title: 'Groupes de diffusion',
				hint: `Listes de messagerie : un message à l’adresse du groupe (@${org?.mail_domain ?? '…'}) est relayé à ses membres.`,
				mail: true,
				items: own.filter((g) => g.type === 'distribution')
			},
			{
				key: 'builtin',
				title: 'Groupes intégrés',
				hint: 'Créés par Active Directory.',
				mail: false,
				items: shown.filter((g) => isSystem(g))
			}
		];
		return list.filter((x) => x.items.length > 0);
	});

	function effective(g: DirGroup) {
		const all = [...effectiveMembers(g, groupMap)];
		const direct = (g.members ?? []).filter((m) => !groupMap.has(m.toLowerCase())).length;
		return { all, nested: all.length > direct };
	}

	// ------------------------------------------------------------ creation
	let creating = $state(false);
	let nName = $state('');
	let nType = $state<'security' | 'distribution'>('security');
	let nDescription = $state('');
	let nError = $state('');
	const slug = (s: string) =>
		s
			.normalize('NFD')
			.replace(/\p{Mn}/gu, '')
			.toLowerCase()
			.replace(/[^a-z0-9._]+/g, '-')
			.replace(/^[-.]+|[-.]+$/g, '');

	async function create(e: SubmitEvent) {
		e.preventDefault();
		nError = '';
		if (!nName.trim()) {
			nError = 'Le nom est obligatoire.';
			return;
		}
		try {
			const g = await api<DirGroup>('POST', '/groups', { name: nName, type: nType, description: nDescription });
			creating = false;
			toast(`Groupe ${g.name} créé${g.mail ? ' · ' + g.mail : ''}`);
			await load();
			openManage(g);
		} catch (err) {
			nError = dirErrorText(err);
		}
	}

	// ------------------------------------------------------------- manage
	let manageId = $state<string | null>(null);
	const managed = $derived(groups.find((g) => g.id === manageId) ?? null);
	let mError = $state('');
	let mDescription = $state('');
	let mMail = $state('');
	let mAliases = $state('');
	let sentAliases: string[] = [];

	function openManage(g: DirGroup) {
		manageId = g.id;
		mDescription = g.description;
		mMail = g.mail;
		mAliases = (g.aliases ?? []).join('\n');
		mError = '';
	}

	async function act(fn: () => Promise<unknown>, done?: string) {
		mError = '';
		try {
			await fn();
			if (done) toast(done);
			await load();
		} catch (err) {
			mError = dirErrorText(err, { aliases: sentAliases });
		}
	}
	const members = (g: DirGroup, add: string[], remove: string[]) => api('POST', `/groups/${g.id}/members`, { add, remove });
	// Description and address are saved by the button; the rest at once.
	const detailsChanged = (g: DirGroup) =>
		(mDescription ?? '') !== (g.description ?? '') || (mMail ?? '') !== (g.mail ?? '') || aliasesDiffer(parseAliases(mAliases), g.aliases ?? []);
	const saveDetails = (g: DirGroup) => {
		const body: Record<string, unknown> = { description: mDescription, mail: mMail };
		sentAliases = parseAliases(mAliases);
		if (aliasesDiffer(sentAliases, g.aliases ?? [])) body.aliases = sentAliases;
		return act(() => api('PATCH', `/groups/${g.id}`, body), `Groupe ${g.name} enregistré`);
	};
	const setOwner = (g: DirGroup, dn: string) => act(() => api('PATCH', `/groups/${g.id}`, { managed_by: dn }), `Propriétaire de ${g.name} modifié`);
	const remove = (g: DirGroup) =>
		window.confirm(`Supprimer le groupe ${g.name} ? Ses membres perdront les droits qu’il donne ; il reste restaurable depuis la corbeille, avec ses membres.`) &&
		act(async () => {
			await api('DELETE', `/groups/${g.id}`);
			manageId = null;
		}, `Groupe ${g.name} supprimé`);

	const usedBy = (g: DirGroup) => (g.member_of ?? []).map((dn) => groupMap.get(dn.toLowerCase())?.name ?? rdnValue(dn));
</script>

<svelte:head><title>Groupes — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<h1>Groupes</h1>
		<p>
			{shown.length} {shown.length > 1 ? 'groupes' : 'groupe'} de l’annuaire, classés par type.
		</p>
	</div>
	{#if canWrite && loaded && !notReady}
		<button type="button" class="btnp" onclick={() => ((creating = true), (nName = ''), (nType = 'security'), (nDescription = ''), (nError = ''))}
			>+ Nouveau groupe</button
		>
	{/if}
</div>

{#if notReady}
	<div class="alert info">Le domaine n’est pas encore installé. Rendez-vous sur <a href="/controllers">Contrôleurs de domaine</a> pour créer le domaine.</div>
{/if}
{#if error}<div class="alert error">{error}</div>{/if}

{#if loaded && !notReady}
	<div class="row tools">
		<div class="pills" role="tablist" aria-label="Type de groupe">
			{#each pills as [k, label] (k)}
				<button type="button" role="tab" aria-selected={filter === k} class="pill" class:on={filter === k} onclick={() => (filter = k)}>{label} · {counts[k]}</button>
			{/each}
		</div>
		<input class="inp search" type="search" placeholder="Rechercher un groupe, une adresse…" bind:value={query} aria-label="Rechercher" />
		<label class="row small muted"><input type="checkbox" bind:checked={showBuiltin} /> Groupes intégrés</label>
	</div>
	{#each sections as sec (sec.key)}
		<section class="card group-card" style="overflow-x: auto">
			<div class="sec-head">
				<h2>{sec.title} <span class="muted count">· {sec.items.length}</span></h2>
				<p class="muted small">{sec.hint}</p>
			</div>
			<table class="t">
				<thead>
					<tr>
						<th class="c-name">Groupe</th>
						{#if sec.key === 'builtin'}<th class="hide-m">Type</th>{/if}
						{#if sec.mail}<th class="hide-m">Adresse e-mail</th>{/if}
						<th class="hide-m">Membres effectifs</th>
						<th></th>
					</tr>
				</thead>
				<tbody>
					{#each sec.items as g (g.id)}
						{@const eff = effective(g)}
						<tr>
							<td class="c-name">
								<b>{g.name}</b>
								{#if g.auto_membership}<span class="chip accent" title="Membres tenus à jour par une règle d’adhésion automatique">Automatique</span>{/if}
								{#if g.description}<div class="muted small">{g.description}</div>{/if}
								<div class="only-m muted small">
									{#if sec.mail && g.mail}{g.mail + ' · '}{/if}{eff.all.length
										? `${eff.all.length} ${eff.all.length > 1 ? 'membres' : 'membre'}`
										: 'aucun membre'}
								</div>
							</td>
							{#if sec.key === 'builtin'}
								<td class="hide-m">{#if g.type === 'distribution'}<span class="chip accent">Diffusion</span>{:else}<span class="chip">Sécurité</span>{/if}</td>
							{/if}
							{#if sec.mail}<td class="hide-m">{g.mail || '—'}{#if g.aliases?.length}<div class="muted small">alias : {g.aliases.join(', ')}</div>{/if}</td>{/if}
							<td class="hide-m small">
								{#if eff.all.length}
									<b>{eff.all.length}</b>
									<span class="muted">· {eff.all.slice(0, 4).map(memberLabel).join(', ')}{eff.all.length > 4 ? '…' : ''}{eff.nested ? ' (dont imbriqués)' : ''}</span>
								{:else}
									<span class="chip warn">Aucun membre</span>
								{/if}
							</td>
							<td style="text-align: right"><button type="button" class="btn sm" onclick={() => openManage(g)}>Gérer</button></td>
						</tr>
					{/each}
				</tbody>
			</table>
		</section>
	{:else}
		<section class="card empty-card"><p class="muted">Aucun groupe ne correspond.</p></section>
	{/each}
{/if}

{#if creating}
	<Modal title="Nouveau groupe" onclose={() => (creating = false)}>
		<form class="stack" onsubmit={create}>
			<label class="field">Nom<input class="inp" bind:value={nName} autocomplete="off" /></label>
			<fieldset class="row" style="border: 0; padding: 0; margin: 0; gap: 16px">
				<legend class="small" style="font-weight: 600; margin-bottom: 6px">Type</legend>
				<label class="row"><input type="radio" value="security" bind:group={nType} /> Sécurité</label>
				<label class="row"><input type="radio" value="distribution" bind:group={nType} /> Diffusion</label>
			</fieldset>
			<div class="muted small">
				{#if nType === 'distribution'}Adresse créée : <b>{slug(nName) || '…'}@{org?.mail_domain}</b>{:else}Groupe de sécurité : utilisable dans les droits, sudo,
					HBAC et SSO.{/if}
			</div>
			<label class="field">Description<input class="inp" bind:value={nDescription} /></label>
			{#if nError}<div class="alert error">{nError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (creating = false)}>Annuler</button>
				<button type="submit" class="btnp">Créer</button>
			</div>
		</form>
	</Modal>
{/if}

{#if managed}
	{@const g = managed}
	{@const eff = effective(g)}
	{@const directUsers = (g.members ?? []).filter((m) => !groupMap.has(m.toLowerCase()))}
	{@const nested = (g.members ?? []).filter((m) => groupMap.has(m.toLowerCase()))}
	<Modal title="Groupe {g.name}" onclose={() => (manageId = null)}>
		<div class="stack">
			<div class="row">
				{#if g.type === 'distribution'}<span class="chip accent">Diffusion</span>{:else}<span class="chip">Sécurité</span>{/if}
				{#if g.builtin}<span class="chip">Intégré</span>{/if}
				{#if g.auto_membership}<span class="chip accent">Adhésion automatique</span>{/if}
				{#if g.mail}<span class="small">{g.mail}{#if g.aliases?.length}{' · alias : ' + g.aliases.join(', ')}{/if}</span>{/if}
			</div>
			<div class="muted small mono dn">{g.dn}</div>

			<div class="stack" style="gap: 6px">
				<b class="small">Membres directs ({directUsers.length}) · effectifs {eff.all.length}</b>
				{#if g.auto_membership}
					<div class="alert info small">
						Membres tenus à jour par une règle : un compte qui correspond est ajouté, les autres membres sont retirés.
						<a href="/auto-membership">Voir la règle</a>
					</div>
				{/if}
				<div class="row" style="gap: 6px">
					{#each directUsers as m (m)}
						<span class="chip gchip">{memberLabel(m)}{#if canWrite && !g.auto_membership}<button type="button" class="x" aria-label="Retirer {memberLabel(m)}" onclick={() => act(() => members(g, [], [m]))}>✕</button>{/if}</span>
					{:else}<span class="muted small">Aucun membre direct.</span>{/each}
				</div>
				{#if canWrite && !g.auto_membership}
					<select class="inp" aria-label="Ajouter un membre" onchange={(e) => { const v = e.currentTarget.value; e.currentTarget.value = ''; if (v) act(() => members(g, [v], []), `${memberLabel(v)} ajouté à ${g.name}`); }}>
						<option value="">Ajouter un membre…</option>
						{#each users.filter((u) => !isSystem(u) && !directUsers.some((m) => sameDN(m, u.dn))) as u (u.id)}<option value={u.dn}>{u.display_name} ({u.login})</option>{/each}
					</select>
				{/if}
			</div>

			<div class="stack" style="gap: 6px">
				<b class="small">Groupes imbriqués</b>
				<div class="row" style="gap: 6px">
					{#each nested as m (m)}
						<span class="chip gchip">{memberLabel(m)}{#if canWrite && !g.auto_membership}<button type="button" class="x" aria-label="Retirer {memberLabel(m)}" onclick={() => act(() => members(g, [], [m]))}>✕</button>{/if}</span>
					{:else}<span class="muted small">Aucun</span>{/each}
				</div>
				{#if canWrite && !g.auto_membership}
					<select class="inp" aria-label="Imbriquer un groupe" onchange={(e) => { const v = e.currentTarget.value; e.currentTarget.value = ''; if (v) act(() => members(g, [v], []), `${memberLabel(v)} imbriqué dans ${g.name}`); }}>
						<option value="">Imbriquer un groupe (ses membres héritent)…</option>
						{#each groups.filter((x) => x.id !== g.id && !isSystem(x) && !nested.some((m) => sameDN(m, x.dn))) as x (x.id)}<option value={x.dn}>{x.name}</option>{/each}
					</select>
				{/if}
			</div>

			<label class="field">Propriétaire (valide les demandes d’accès)
				<select class="inp" value={g.managed_by ?? ''} disabled={!canWrite} onchange={(e) => setOwner(g, e.currentTarget.value)}>
					<option value="">Aucun</option>
					{#each users.filter((u) => !isSystem(u)) as u (u.id)}<option value={u.dn}>{u.display_name} ({u.login})</option>{/each}
				</select>
			</label>

			<div class="small"><b>Membre de</b> : {usedBy(g).join(', ') || 'aucun groupe'} · OU {ouPath(g.ou, base)}</div>

			{#if canWrite}
				<label class="field">Description<input class="inp" bind:value={mDescription} /></label>
				<label class="field">Adresse e-mail<input class="inp" type="email" bind:value={mMail} /></label>
				<label class="field">
					Alias
					<textarea class="inp" rows="2" bind:value={mAliases} placeholder="direction@entreprise.fr" spellcheck="false"></textarea>
					<span class="muted small">Autres adresses du groupe, une par ligne{managed?.type === 'distribution' ? ' : le courrier est remis à tous les membres' : ''}.</span>
				</label>
				<div class="muted small">{g.auto_membership ? 'Le propriétaire est enregistré dès qu’il est choisi.' : 'Membres, groupes imbriqués et propriétaire sont enregistrés dès qu’ils sont choisis.'}</div>
				<div class="row" style="justify-content: space-between">
					{#if !g.builtin}<button type="button" class="btn sm danger" onclick={() => remove(g)}>Supprimer le groupe</button>{:else}<span></span>{/if}
					{#if detailsChanged(g)}
						<div class="row">
							<button type="button" class="btn" onclick={() => openManage(g)}>Annuler</button>
							<button type="button" class="btnp" onclick={() => saveDetails(g)}>Enregistrer</button>
						</div>
					{:else}
						<button type="button" class="btn" onclick={() => (manageId = null)}>Fermer</button>
					{/if}
				</div>
			{/if}
			{#if mError}<div class="alert error">{mError}</div>{/if}
		</div>
	</Modal>
{/if}

<style>
	.tools { margin: 18px 0 14px; flex-wrap: wrap; gap: 12px; }
	.search { flex: 1 1 240px; max-width: 360px; }
	.tools label { margin-left: auto; }
	.pills { display: flex; flex-wrap: wrap; gap: 6px; }
	.pill { font: inherit; font-size: 13px; border: 1px solid var(--border); background: var(--surface); border-radius: 999px; padding: 5px 12px; cursor: pointer; color: var(--text); }
	.pill.on { background: var(--accent-bg); border-color: #c7d2fe; color: var(--link); font-weight: 600; }
	.group-card { margin-bottom: 16px; }
	.sec-head { padding: 16px 20px 6px; }
	.sec-head h2 { font-size: 15px; margin: 0; }
	.sec-head p { margin: 2px 0 0; }
	.count { font-weight: 400; }
	.c-name { width: 40%; }
	.empty-card { padding: 18px 20px; }
	.only-m { display: none; }
	@media (max-width: 760px) {
		.only-m { display: block; }
	}
	.dn { font-size: 11px; word-break: break-all; }
	.gchip { display: inline-flex; align-items: center; gap: 4px; }
	.x { border: 0; background: none; cursor: pointer; color: var(--muted); padding: 0 0 0 2px; font-size: 11px; }
	.x:hover { color: var(--danger); }
</style>
