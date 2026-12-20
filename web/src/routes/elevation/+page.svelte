<script lang="ts">
	import { onMount } from 'svelte';
	import { api, type Device, type DirGroup, type Elevation, type ElevationRule } from '#lib/api.ts';
	import { can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';
	import { dirErrorText } from '#lib/directory.ts';
	import { elevationDetail, elevationStatuses, formatDate } from '#lib/i18n.ts';
	import Modal from '#lib/components/Modal.svelte';

	let tab = $state<'requests' | 'rules'>('requests');
	let filter = $state('open');
	let requests = $state<Elevation[] | null>(null);
	let pending = $state(0);
	let canApprove = $state(false);
	let rules = $state<ElevationRule[] | null>(null);
	let devices = $state<Device[]>([]);
	let groups = $state<DirGroup[]>([]);
	let error = $state('');
	const canWrite = $derived(can('policies.write'));

	async function loadRequests() {
		try {
			const r = await api<{ requests: Elevation[] | null; pending: number; can_approve: boolean }>(
				'GET',
				`/elevations${filter ? `?status=${filter}` : ''}`
			);
			requests = r.requests ?? [];
			pending = r.pending;
			canApprove = r.can_approve;
		} catch (err) {
			error = dirErrorText(err);
		}
	}
	async function load() {
		error = '';
		try {
			const [r, d] = await Promise.all([
				api<{ rules: ElevationRule[] | null }>('GET', '/policies/elevation'),
				api<{ devices: Device[] | null }>('GET', '/devices')
			]);
			rules = r.rules ?? [];
			devices = d.devices ?? [];
		} catch (err) {
			error = dirErrorText(err);
		}
		await loadRequests();
	}
	onMount(() => {
		load();
		// New requests and ends show up without reloading.
		const t = setInterval(loadRequests, 30000);
		return () => clearInterval(t);
	});

	const deviceName = (id: string) => devices.find((d) => d.id === id)?.name ?? id;
	const hostsText = (r: { all_hosts: boolean; hosts: string[] }) =>
		r.all_hosts ? 'Tous les ordinateurs' : r.hosts.length ? r.hosts.map(deviceName).join(', ') : 'Aucun ordinateur';

	// ------------------------------------------------------- decisions
	let decision = $state<{ e: Elevation; action: 'approve' | 'deny' | 'revoke' } | null>(null);
	let note = $state('');
	let dError = $state('');
	let busy = $state(false);
	const actionTexts = {
		approve: { title: 'Approuver la demande', button: 'Approuver', done: 'approuvée' },
		deny: { title: 'Refuser la demande', button: 'Refuser', done: 'refusée' },
		revoke: { title: 'Retirer l’élévation', button: 'Retirer maintenant', done: 'retirée' }
	};
	function decide(e: Elevation, action: 'approve' | 'deny' | 'revoke') {
		decision = { e, action };
		note = '';
		dError = '';
	}
	async function confirm(ev: SubmitEvent) {
		ev.preventDefault();
		if (!decision) return;
		busy = true;
		dError = '';
		try {
			await api('POST', `/elevations/${decision.e.id}/${decision.action}`, { note: note.trim() });
			toast(`Élévation de ${decision.e.user_login} ${actionTexts[decision.action].done}`);
			decision = null;
			await loadRequests();
		} catch (err) {
			dError = dirErrorText(err);
		} finally {
			busy = false;
		}
	}

	// ------------------------------------------------------- rules
	let open = $state(false);
	let edit = $state<ElevationRule | null>(null);
	let fName = $state('');
	let fDescription = $state('');
	let fGroups = $state<string[]>([]);
	let fAll = $state(false);
	let fHosts = $state<string[]>([]);
	let fNoPassword = $state(false);
	let fMaxHours = $state(4);
	let fEnabled = $state(true);
	let fError = $state('');
	let gQuery = $state('');

	async function openEditor(r: ElevationRule | null) {
		edit = r;
		fName = r?.name ?? '';
		fDescription = r?.description ?? '';
		fGroups = r ? [...r.groups] : [];
		fAll = r?.all_hosts ?? false;
		fHosts = r ? [...r.hosts] : [];
		fNoPassword = r?.no_password ?? false;
		fMaxHours = r?.max_hours ?? 4;
		fEnabled = r?.enabled ?? true;
		fError = '';
		gQuery = '';
		open = true;
		if (groups.length === 0) {
			try {
				const g = await api<{ groups: DirGroup[] | null }>('GET', '/groups');
				groups = (g.groups ?? []).filter((x) => x.type === 'security').sort((a, b) => a.name.localeCompare(b.name, 'fr'));
			} catch (err) {
				fError = dirErrorText(err);
			}
		}
	}
	const shownGroups = $derived.by(() => {
		const q = gQuery.trim().toLowerCase();
		return q ? groups.filter((g) => g.name.toLowerCase().includes(q) || fGroups.includes(g.name)) : groups;
	});
	const ruleBody = (r: ElevationRule) => ({
		name: r.name,
		description: r.description,
		groups: r.groups,
		all_hosts: r.all_hosts,
		hosts: r.hosts,
		no_password: r.no_password,
		max_hours: r.max_hours,
		enabled: r.enabled
	});

	async function save(e: SubmitEvent) {
		e.preventDefault();
		fError = '';
		const body = {
			name: fName.trim(),
			description: fDescription.trim(),
			groups: fGroups,
			all_hosts: fAll,
			hosts: fAll ? [] : fHosts,
			no_password: fNoPassword,
			max_hours: Number(fMaxHours),
			enabled: fEnabled
		};
		if (edit?.enabled && !fEnabled && !window.confirm('Désactiver la règle met fin à ses demandes en attente et à ses élévations en cours. Continuer ?')) return;
		try {
			if (edit) await api('PUT', `/policies/elevation/${edit.id}`, body);
			else await api('POST', '/policies/elevation', body);
			toast(`Règle « ${body.name} » enregistrée`);
			open = false;
			await load();
		} catch (err) {
			fError = dirErrorText(err);
		}
	}
	async function toggle(r: ElevationRule) {
		if (r.enabled && !window.confirm(`Désactiver « ${r.name} » met fin à ses demandes en attente et à ses élévations en cours. Continuer ?`)) return;
		try {
			await api('PUT', `/policies/elevation/${r.id}`, { ...ruleBody(r), enabled: !r.enabled });
			toast(`Règle « ${r.name} » ${r.enabled ? 'désactivée' : 'activée'}`);
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}
	async function remove(r: ElevationRule) {
		if (!window.confirm(`Supprimer la règle « ${r.name} » ? Ses demandes en attente sont annulées et ses élévations en cours prennent fin ; l’historique est gardé.`)) return;
		try {
			await api('DELETE', `/policies/elevation/${r.id}`);
			toast(`Règle « ${r.name} » supprimée`);
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}
</script>

<svelte:head><title>Élévation temporaire — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<div class="muted small">Politiques / Élévation temporaire</div>
		<h1>Élévation temporaire</h1>
		<p>
			Les membres des groupes d’une règle demandent, depuis <a href="/compte#elevation">Mon espace</a>, des droits d’administrateur pour
			quelques heures : <code>sudo</code> sur les <a href="/devices">serveurs Linux</a>, le groupe local Administrateurs sous Windows. Un
			approbateur (permission « Approuver les élévations temporaires ») accepte ou refuse ; la durée court à partir de l’approbation et les ordinateurs
			retirent les droits à l’heure dite, même sans joindre la console.
		</p>
	</div>
	{#if canWrite}<button type="button" class="btnp" onclick={() => { tab = 'rules'; openEditor(null); }}>+ Nouvelle règle</button>{/if}
</div>

{#if error}<div class="alert error" style="margin-bottom: 12px">{error}</div>{/if}

<div class="pills" role="tablist" style="margin: 0 0 12px">
	<button type="button" role="tab" aria-selected={tab === 'requests'} class="pill" class:on={tab === 'requests'} onclick={() => (tab = 'requests')}>
		Demandes{#if pending} <span class="chip warn">{pending} en attente</span>{/if}
	</button>
	<button type="button" role="tab" aria-selected={tab === 'rules'} class="pill" class:on={tab === 'rules'} onclick={() => (tab = 'rules')}>
		Règles{rules ? ` · ${rules.length}` : ''}
	</button>
</div>

{#if tab === 'requests'}
	<div class="row" style="margin-bottom: 10px; gap: 10px; flex-wrap: wrap">
		<label class="row small" style="gap: 6px"
			>Afficher
			<select class="inp" style="width: auto" bind:value={filter} onchange={loadRequests}>
				<option value="open">En attente et actives</option>
				<option value="">Toutes</option>
				{#each Object.entries(elevationStatuses) as [k, s] (k)}<option value={k}>{s.label}</option>{/each}
			</select>
		</label>
		{#if !canApprove}<span class="muted small">Vous pouvez consulter les demandes ; seuls les approbateurs les traitent.</span>{/if}
	</div>
	{#if requests}
		<section class="card">
			<div style="overflow-x: auto">
				<table class="t" style="min-width: 860px">
					<thead>
						<tr><th>Demandeur</th><th>Droit</th><th>Durée</th><th>Motif</th><th>Demandé</th><th>État</th>{#if canApprove}<th></th>{/if}</tr>
					</thead>
					<tbody>
						{#each requests as e (e.id)}
							{@const st = elevationStatuses[e.status]}
							<tr>
								<td><b>{e.user_name || e.user_login}</b><div class="muted small mono">{e.user_login}</div></td>
								<td>
									{e.rule_name}
									<div class="muted small">{hostsText(e)}{e.no_password ? ' · sudo sans mot de passe' : ''}</div>
								</td>
								<td>{e.hours} h</td>
								<td class="reason">{e.reason}{#if e.note}<div class="muted small">Commentaire : {e.note}</div>{/if}</td>
								<td class="small" style="white-space: nowrap">{formatDate(e.created_at)}</td>
								<td><span class="chip {st?.chip ?? ''}">{st?.label ?? e.status}</span><div class="muted small">{elevationDetail(e)}</div></td>
								{#if canApprove}
									<td style="text-align: right; white-space: nowrap">
										{#if e.status === 'pending'}
											<button type="button" class="btn sm" onclick={() => decide(e, 'approve')}>Approuver</button>
											<button type="button" class="lnk bad-t" onclick={() => decide(e, 'deny')}>Refuser</button>
										{:else if e.status === 'active'}
											<button type="button" class="lnk bad-t" onclick={() => decide(e, 'revoke')}>Retirer</button>
										{/if}
									</td>
								{/if}
							</tr>
						{:else}
							<tr><td colspan="7" class="muted small">{filter === 'open' ? 'Aucune demande en attente ni élévation en cours.' : 'Aucune demande.'}</td></tr>
						{/each}
					</tbody>
				</table>
			</div>
		</section>
	{/if}
{:else if rules}
	<section class="card">
		<div style="overflow-x: auto">
			<table class="t" style="min-width: 760px">
				<thead>
					<tr><th>Règle</th><th>Groupes autorisés à demander</th><th>Ordinateurs</th><th>Durée max.</th><th>État</th>{#if canWrite}<th></th>{/if}</tr>
				</thead>
				<tbody>
					{#each rules as r (r.id)}
						<tr class:off={!r.enabled}>
							<td><b>{r.name}</b>{#if r.description}<div class="muted small">{r.description}</div>{/if}</td>
							<td>{r.groups.join(', ')}</td>
							<td class="small">{hostsText(r)}{#if r.no_password}<div><span class="chip warn">sudo sans mot de passe</span></div>{/if}</td>
							<td>{r.max_hours} h</td>
							<td>{#if r.enabled}<span class="chip ok">active</span>{:else}<span class="chip">désactivée</span>{/if}</td>
							{#if canWrite}
								<td style="text-align: right; white-space: nowrap">
									<button type="button" class="lnk" onclick={() => openEditor(r)}>Modifier</button> ·
									<button type="button" class="lnk" onclick={() => toggle(r)}>{r.enabled ? 'Désactiver' : 'Activer'}</button> ·
									<button type="button" class="lnk bad-t" onclick={() => remove(r)}>Supprimer</button>
								</td>
							{/if}
						</tr>
					{:else}
						<tr><td colspan="6" class="muted small">Aucune règle : personne ne peut demander d’élévation.</td></tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>
{/if}

{#if decision}
	{@const e = decision.e}
	<Modal title={actionTexts[decision.action].title} onclose={() => (decision = null)}>
		<form class="stack" onsubmit={confirm}>
			<dl class="sum">
				<dt>Demandeur</dt><dd>{e.user_name || e.user_login} <span class="muted mono small">{e.user_login}</span></dd>
				<dt>Droit</dt><dd>{e.rule_name} — {hostsText(e)}</dd>
				<dt>Durée</dt><dd>{e.hours} h{decision.action === 'approve' ? ' à partir de maintenant' : ''}</dd>
				<dt>Motif</dt><dd class="reason">{e.reason}</dd>
			</dl>
			{#if decision.action === 'approve'}
				<p class="muted small">
					Les ordinateurs appliquent l’élévation à leur prochaine synchronisation (une minute au plus). Sous Windows, le demandeur doit fermer puis
					rouvrir sa session.
				</p>
			{:else if decision.action === 'revoke'}
				<p class="muted small">
					Les ordinateurs retirent les droits à leur prochaine synchronisation. Une session déjà ouverte en root (Linux) ou avec un jeton
					d’administrateur (Windows) le reste jusqu’à sa fermeture.
				</p>
			{/if}
			<label class="field">Commentaire pour le demandeur (facultatif)<textarea class="inp" rows="2" maxlength="500" bind:value={note}></textarea></label>
			{#if dError}<div class="alert error">{dError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (decision = null)}>Annuler</button>
				<button type="submit" class={decision.action === 'approve' ? 'btnp' : 'btn danger'} disabled={busy}>{actionTexts[decision.action].button}</button>
			</div>
		</form>
	</Modal>
{/if}

{#if open}
	<Modal title={edit ? `Modifier « ${edit.name} »` : 'Nouvelle règle d’élévation'} onclose={() => (open = false)}>
		<form class="stack" onsubmit={save}>
			<label class="field">Nom<input class="inp" bind:value={fName} maxlength="64" placeholder="Maintenance des serveurs web" required /></label>
			<label class="field">Description<input class="inp" bind:value={fDescription} maxlength="256" /></label>
			<fieldset class="box">
				<legend>Groupes autorisés à demander</legend>
				<input class="inp" type="search" placeholder="Rechercher un groupe…" aria-label="Rechercher un groupe" bind:value={gQuery} />
				<div class="list">
					{#each shownGroups as g (g.id)}
						<label class="row"><input type="checkbox" value={g.name} bind:group={fGroups} /> {g.name}{#if g.description}<span class="muted small"> — {g.description}</span>{/if}</label>
					{:else}
						<span class="muted small">Aucun groupe de sécurité.</span>
					{/each}
				</div>
			</fieldset>
			<fieldset class="box">
				<legend>Ordinateurs</legend>
				<label class="row"><input type="radio" name="hosts" value={false} bind:group={fAll} /> Ordinateurs choisis</label>
				<label class="row"><input type="radio" name="hosts" value={true} bind:group={fAll} /> Tous les ordinateurs, y compris ceux inscrits plus tard</label>
				<p class="muted small" style="margin: 0">Jamais les contrôleurs de domaine.</p>
				{#if !fAll}
					<div class="list">
						{#each devices as d (d.id)}
							<label class="row"><input type="checkbox" value={d.id} bind:group={fHosts} /> <span class="mono">{d.dns_host_name || d.name}</span></label>
						{:else}
							<span class="muted small">Aucun ordinateur inscrit.</span>
						{/each}
					</div>
				{/if}
			</fieldset>
			<label class="field"
				>Durée maximale d’une élévation
				<select class="inp" bind:value={fMaxHours}>
					{#each [1, 2, 3, 4, 5, 6, 7, 8] as h (h)}<option value={h}>{h} h</option>{/each}
				</select>
			</label>
			<label class="row"><input type="checkbox" bind:checked={fNoPassword} /> sudo sans mot de passe (NOPASSWD, Linux)</label>
			<label class="row"><input type="checkbox" bind:checked={fEnabled} /> Règle active</label>
			{#if fError}<div class="alert error">{fError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (open = false)}>Annuler</button>
				<button type="submit" class="btnp" disabled={!fName.trim() || fGroups.length === 0 || (!fAll && fHosts.length === 0)}>Enregistrer</button>
			</div>
		</form>
	</Modal>
{/if}

<style>
	.pills { display: flex; flex-wrap: wrap; gap: 6px; }
	.pill { font: inherit; font-size: 13px; border: 1px solid var(--border); background: var(--surface); border-radius: 999px; padding: 5px 12px; cursor: pointer; color: var(--text); }
	.pill.on { background: var(--accent-bg); border-color: #c7d2fe; color: var(--link); font-weight: 600; }
	.box { border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; margin: 0; display: grid; gap: 6px; font-size: 13px; }
	.box legend { padding: 0 4px; font-weight: 500; }
	.list { max-height: 220px; overflow-y: auto; display: grid; gap: 4px; }
	.off td { opacity: 0.6; }
	.bad-t { color: var(--danger); }
	.reason { max-width: 280px; overflow-wrap: anywhere; }
	.sum { display: grid; grid-template-columns: max-content 1fr; gap: 4px 12px; margin: 0; font-size: 13px; }
	.sum dt { color: var(--muted); }
	.sum dd { margin: 0; }
</style>
