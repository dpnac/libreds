<script lang="ts">
	import { onMount } from 'svelte';
	import { api, ApiError, type DirGroup, type DirUser } from '#lib/api.ts';
	import { auth, can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';
	import { byDN, dirErrorText, isSystem, effectiveMembers, ouPath, rdnValue, sameDN } from '#lib/directory.ts';
	import Modal from '#lib/components/Modal.svelte';

	let groups = $state<DirGroup[]>([]);
	let users = $state<DirUser[]>([]);
	let loaded = $state(false);
	let notReady = $state(false);
	let error = $state('');
	let query = $state('');
	let showBuiltin = $state(false);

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
	onMount(load);

	const shown = $derived(
		groups.filter((g) => {
			if (!showBuiltin && isSystem(g)) return false;
			const q = query.trim().toLowerCase();
			return !q || [g.name, g.description, g.mail].some((v) => v?.toLowerCase().includes(q));
		})
	);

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

	function openManage(g: DirGroup) {
		manageId = g.id;
		mDescription = g.description;
		mMail = g.mail;
		mError = '';
	}

	async function act(fn: () => Promise<unknown>, done?: string) {
		mError = '';
		try {
			await fn();
			if (done) toast(done);
			await load();
		} catch (err) {
			mError = dirErrorText(err);
		}
	}
	const members = (g: DirGroup, add: string[], remove: string[]) => api('POST', `/groups/${g.id}/members`, { add, remove });
	// Description and address are saved by the button; the rest at once.
	const detailsChanged = (g: DirGroup) => (mDescription ?? '') !== (g.description ?? '') || (mMail ?? '') !== (g.mail ?? '');
	const saveDetails = (g: DirGroup) =>
		act(() => api('PATCH', `/groups/${g.id}`, { description: mDescription, mail: mMail }), `Groupe ${g.name} enregistré`);
	const setOwner = (g: DirGroup, dn: string) => act(() => api('PATCH', `/groups/${g.id}`, { managed_by: dn }), `Propriétaire de ${g.name} modifié`);
	const remove = (g: DirGroup) =>
		window.confirm(`Supprimer le groupe ${g.name} ? Ses membres perdront les droits qu’il donne.`) &&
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
			{shown.length} groupes · les groupes de diffusion reçoivent une adresse @{org?.mail_domain ?? ''} relayée par la messagerie.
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
		<input class="inp search" type="search" placeholder="Rechercher un groupe…" bind:value={query} aria-label="Rechercher" />
		<label class="row small muted"><input type="checkbox" bind:checked={showBuiltin} /> Groupes intégrés</label>
	</div>
	<section class="card" style="overflow-x: auto">
		<table class="t">
			<thead><tr><th>Groupe</th><th>Type</th><th class="hide-m">Adresse e-mail</th><th class="hide-m">Membres effectifs</th><th></th></tr></thead>
			<tbody>
				{#each shown as g (g.id)}
					{@const eff = effective(g)}
					<tr>
						<td>
							<b>{g.name}</b>{#if g.builtin}<span class="chip" style="margin-left: 6px">Intégré</span>{/if}
							{#if g.description}<div class="muted small">{g.description}</div>{/if}
						</td>
						<td>{#if g.type === 'distribution'}<span class="chip accent">Diffusion</span>{:else}<span class="chip">Sécurité</span>{/if}</td>
						<td class="hide-m">{g.mail || '—'}</td>
						<td class="hide-m small">
							<b>{eff.all.length}</b>
							{#if eff.all.length}<span class="muted">· {eff.all.slice(0, 4).map(memberLabel).join(', ')}{eff.all.length > 4 ? '…' : ''}{eff.nested ? ' (dont imbriqués)' : ''}</span>{/if}
						</td>
						<td style="text-align: right"><button type="button" class="btn sm" onclick={() => openManage(g)}>Gérer</button></td>
					</tr>
				{:else}
					<tr><td colspan="5" class="muted">Aucun groupe ne correspond.</td></tr>
				{/each}
			</tbody>
		</table>
	</section>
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
				{#if g.mail}<span class="small">{g.mail}</span>{/if}
			</div>
			<div class="muted small mono dn">{g.dn}</div>

			<div class="stack" style="gap: 6px">
				<b class="small">Membres directs ({directUsers.length}) · effectifs {eff.all.length}</b>
				<div class="row" style="gap: 6px">
					{#each directUsers as m (m)}
						<span class="chip gchip">{memberLabel(m)}{#if canWrite}<button type="button" class="x" aria-label="Retirer {memberLabel(m)}" onclick={() => act(() => members(g, [], [m]))}>✕</button>{/if}</span>
					{:else}<span class="muted small">Aucun membre direct.</span>{/each}
				</div>
				{#if canWrite}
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
						<span class="chip gchip">{memberLabel(m)}{#if canWrite}<button type="button" class="x" aria-label="Retirer {memberLabel(m)}" onclick={() => act(() => members(g, [], [m]))}>✕</button>{/if}</span>
					{:else}<span class="muted small">Aucun</span>{/each}
				</div>
				{#if canWrite}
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
				<div class="muted small">Membres, groupes imbriqués et propriétaire sont enregistrés dès qu’ils sont choisis.</div>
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
	.tools { margin: 18px 0 14px; justify-content: space-between; }
	.search { flex: 1 1 240px; max-width: 360px; }
	.dn { font-size: 11px; word-break: break-all; }
	.gchip { display: inline-flex; align-items: center; gap: 4px; }
	.x { border: 0; background: none; cursor: pointer; color: var(--muted); padding: 0 0 0 2px; font-size: 11px; }
	.x:hover { color: var(--danger); }
</style>
