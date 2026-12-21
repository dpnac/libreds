<script lang="ts">
	import { onDestroy } from 'svelte';
	import { ApiError, api, type Controller, type Site, type SiteLink, type Subnet, type Topology } from '#lib/api.ts';
	import CodeInput from '#lib/components/CodeInput.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import { errorMessage, formatDate } from '#lib/i18n.ts';
	import { can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';

	let topo = $state<Topology | null>(null);
	let controllers = $state<Controller[]>([]);
	let error = $state('');
	let tab = $state<'repl' | 'sites'>('repl');
	const canWrite = $derived(can('settings.write'));

	async function load() {
		try {
			const [t, c] = await Promise.all([
				api<Topology>('GET', '/sites').catch((e) => {
					if (e instanceof ApiError && (e.code === 'directory_not_ready' || e.status === 503)) return null;
					throw e;
				}),
				api<{ controllers: Controller[] }>('GET', '/controllers')
			]);
			topo = t;
			controllers = c.controllers;
			error = '';
		} catch (e) {
			error = errorMessage(e);
		}
	}
	$effect(() => {
		void load();
	});
	// While a companion has a queued action, follow it.
	const waiting = $derived(controllers.some((c) => c.jobs.some((j) => ['replicate', 'fsmo_transfer'].includes(j.kind) && ['pending', 'running'].includes(j.status))));
	let timer: ReturnType<typeof setInterval> | undefined;
	$effect(() => {
		clearInterval(timer);
		if (waiting) timer = setInterval(load, 5000);
	});
	onDestroy(() => clearInterval(timer));

	const active = $derived(controllers.filter((c) => c.status === 'active'));
	const primary = $derived(controllers.find((c) => c.role === 'primary'));
	const mainRoles = ['SchemaMaster', 'InfrastructureMaster', 'RidAllocationMaster', 'PdcEmulationMaster', 'DomainNamingMaster'];
	const roleLabels: Record<string, string> = {
		SchemaMaster: 'Schéma',
		InfrastructureMaster: 'Infrastructure',
		RidAllocationMaster: 'RID',
		PdcEmulationMaster: 'Émulateur PDC',
		DomainNamingMaster: 'Attribution des noms de domaine'
	};
	const held = (c: Controller) => mainRoles.filter((r) => c.health.fsmo?.includes(r)).length;
	const holder = $derived(controllers.find((c) => held(c) > 0 && held(c) === Math.max(...controllers.map(held))));
	const siteName = (id: string) => topo?.sites.find((s) => s.id === id)?.name ?? '—';
	const short = (h: string) => h.split('.')[0].toLowerCase();
	const siteOf = (c: Controller) => topo?.sites.find((s) => s.servers.some((x) => short(x.dns_host_name || x.name) === short(c.hostname)));

	function interval(min: number): string {
		if (min % 1440 === 0) return `${min / 1440} j`;
		if (min >= 60 && min % 60 === 0) return `${min / 60} h`;
		if (min > 60) return `${Math.floor(min / 60)} h ${min % 60}`;
		return `${min} min`;
	}

	// Replication: one row per destination and partner.
	function partition(nc: string): string {
		const n = nc.toUpperCase();
		if (n.startsWith('CN=SCHEMA,')) return 'Schéma';
		if (n.startsWith('CN=CONFIGURATION,')) return 'Configuration';
		if (n.startsWith('DC=DOMAINDNSZONES,')) return 'DNS du domaine';
		if (n.startsWith('DC=FORESTDNSZONES,')) return 'DNS de la forêt';
		return 'Domaine';
	}
	const order = ['Domaine', 'Configuration', 'Schéma', 'DNS du domaine', 'DNS de la forêt'];
	interface Row { dest: Controller; partner: string; parts: string[]; last?: string; ok: boolean; errors: string[]; failures: number; pending: boolean }
	const rows = $derived.by(() => {
		const out: Row[] = [];
		for (const c of controllers) {
			const by = new Map<string, Row>();
			for (const l of c.health.replication ?? []) {
				let r = by.get(l.partner.toUpperCase());
				if (!r) {
					r = { dest: c, partner: l.partner, parts: [], ok: true, errors: [], failures: 0, pending: false };
					by.set(l.partner.toUpperCase(), r);
					out.push(r);
				}
				r.parts.push(partition(l.naming_context));
				if (!l.ok) {
					r.ok = false;
					if (l.error && !r.errors.includes(l.error)) r.errors.push(l.error);
				}
				r.failures = Math.max(r.failures, l.failures);
				if (l.last_success && (!r.last || l.last_success < r.last)) r.last = l.last_success;
			}
			for (const r of by.values()) {
				r.parts.sort((a, b) => order.indexOf(a) - order.indexOf(b));
				r.pending = c.jobs.some((j) => j.kind === 'replicate' && ['pending', 'running'].includes(j.status));
			}
		}
		return out;
	});
	const failing = $derived(rows.filter((r) => !r.ok).length);
	const lastJob = (c: Controller, kind: string) => c.jobs.find((j) => j.kind === kind);

	let busy = $state(false);
	async function replicate(r: Row) {
		busy = true;
		try {
			await api('POST', `/controllers/${r.dest.id}/replicate`, { source: r.partner });
			toast(`Réplication ${r.partner.toLowerCase()} → ${r.dest.hostname} demandée : le compagnon la lance sous quelques secondes`);
			await load();
		} catch (e) {
			error = errorMessage(e);
		} finally {
			busy = false;
		}
	}

	// FSMO transfer.
	let fsmoTo = $state<Controller | null>(null);
	let code = $state('');
	let fError = $state('');
	async function transfer(e?: SubmitEvent) {
		e?.preventDefault();
		if (!fsmoTo || busy || !code.trim()) return;
		const c = fsmoTo;
		busy = true;
		fError = '';
		try {
			await api('POST', `/controllers/${c.id}/fsmo`, { current_code: code.trim() });
			fsmoTo = null;
			toast(`Transfert des rôles FSMO vers ${c.hostname} demandé`);
			await load();
		} catch (err) {
			fError = errorMessage(err);
			code = '';
		} finally {
			busy = false;
		}
	}

	// Sites, subnets, links and placement: one form dialog.
	type FormKind = 'site' | 'subnet' | 'link' | 'move';
	let form = $state<{ kind: FormKind; id?: string; name: string; description: string; prefix: string; site_id: string; location: string;
		site_ids: string[]; cost: number; repl_interval: number; host: string } | null>(null);
	let fieldErr = $state<Record<string, string>>({});
	let formError = $state('');
	const blank = { name: '', description: '', prefix: '', site_id: '', location: '', site_ids: [] as string[], cost: 100, repl_interval: 180, host: '' };
	function open(kind: FormKind, values: Partial<typeof blank> & { id?: string } = {}) {
		form = { ...blank, site_id: topo?.sites[0]?.id ?? '', ...values, kind };
		fieldErr = {};
		formError = '';
	}
	const titles: Record<FormKind, [string, string]> = {
		site: ['Nouveau site', 'Modifier le site'],
		subnet: ['Nouveau sous-réseau', 'Modifier le sous-réseau'],
		link: ['Nouveau lien de site', 'Modifier le lien de site'],
		move: ['Changer de site', 'Changer de site']
	};
	const codes: Record<string, string> = {
		required: 'obligatoire',
		invalid: 'valeur invalide',
		taken: 'déjà utilisé',
		too_wide: 'réseau trop large (au moins /8 en IPv4, /16 en IPv6)',
		not_network: 'adresse de réseau attendue (bits d’hôte à zéro, ex. 192.0.2.0/24)',
		too_few: 'choisissez au moins deux sites',
		out_of_range: 'hors limites',
		not_multiple_of_15: 'multiple de 15 minutes'
	};
	const fieldText = (k: string) => (fieldErr[k] ? (codes[fieldErr[k]] ?? fieldErr[k]) : '');
	async function submit(e: SubmitEvent) {
		e.preventDefault();
		if (!form || busy) return;
		const f = form;
		busy = true;
		formError = '';
		try {
			switch (f.kind) {
				case 'site':
					await api(f.id ? 'PUT' : 'POST', f.id ? `/sites/${f.id}` : '/sites', { name: f.name.trim(), description: f.description.trim() });
					toast(f.id ? 'Site modifié' : `Site « ${f.name.trim()} » créé`);
					break;
				case 'subnet':
					await api(f.id ? 'PUT' : 'POST', f.id ? `/sites/subnets/${f.id}` : '/sites/subnets', {
						prefix: f.prefix.trim(), site_id: f.site_id, description: f.description.trim(), location: f.location.trim()
					});
					toast(f.id ? 'Sous-réseau modifié' : `Sous-réseau ${f.prefix.trim()} ajouté`);
					break;
				case 'link':
					await api(f.id ? 'PUT' : 'POST', f.id ? `/sites/links/${f.id}` : '/sites/links', {
						name: f.name.trim(), site_ids: f.site_ids, cost: Number(f.cost), repl_interval: Number(f.repl_interval), description: f.description.trim()
					});
					toast(f.id ? 'Lien de site modifié' : `Lien « ${f.name.trim()} » créé`);
					break;
				case 'move':
					await api('POST', `/sites/${f.site_id}/controllers`, { dns_host_name: f.host });
					toast(`${short(f.host)} placé dans le site ${siteName(f.site_id)}`);
					break;
			}
			form = null;
			await load();
		} catch (err) {
			if (err instanceof ApiError && err.code === 'validation_failed') fieldErr = (err.details?.fields ?? {}) as Record<string, string>;
			else if (err instanceof ApiError && err.code === 'site_unlinked') {
				const names = ((err.details?.sites ?? []) as string[]).map(siteName).join(', ');
				formError = `${errorMessage(err)}${names ? ` (${names})` : ''} Ajoutez d’abord un lien de site.`;
			} else formError = errorMessage(err);
		} finally {
			busy = false;
		}
	}

	let deleting = $state<{ kind: 'site' | 'subnet' | 'link'; id: string; name: string } | null>(null);
	async function remove() {
		if (!deleting || busy) return;
		const d = deleting;
		busy = true;
		try {
			await api('DELETE', d.kind === 'site' ? `/sites/${d.id}` : d.kind === 'subnet' ? `/sites/subnets/${d.id}` : `/sites/links/${d.id}`);
			toast(`« ${d.name} » supprimé`);
			deleting = null;
			await load();
		} catch (e) {
			error = errorMessage(e);
			deleting = null;
		} finally {
			busy = false;
		}
	}

	const subnetsOf = (s: Site) => topo?.subnets.filter((n) => n.site_id === s.id) ?? [];
	const editSubnet = (n: Subnet) => open('subnet', { id: n.id, prefix: n.prefix, site_id: n.site_id, description: n.description ?? '', location: n.location ?? '' });
	const editLink = (l: SiteLink) => open('link', { id: l.id, name: l.name, site_ids: [...l.site_ids], cost: l.cost, repl_interval: l.repl_interval, description: l.description ?? '' });
	const placed = $derived(
		(topo?.sites ?? []).flatMap((s) => s.servers.map((x) => ({ site: s, host: x.dns_host_name || x.name, name: x.name })))
	);
</script>

<svelte:head><title>Sites et réplication — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<div class="muted small">Infrastructure / Sites et réplication</div>
		<h1>Sites et réplication</h1>
		<p>
			Sites Active Directory, sous-réseaux et état de la réplication entre contrôleurs ; les postes trouvent le contrôleur le plus proche grâce aux
			sous-réseaux.
		</p>
	</div>
</div>

{#if error}<div class="alert error" style="margin-bottom: 12px">{error}</div>{/if}

<div class="cards">
	<section class="card pad">
		<h2>Topologie</h2>
		<dl class="kv">
			<dt>Sites</dt><dd>{topo ? topo.sites.map((s) => s.name).join(', ') || '—' : '—'}</dd>
			<dt>Liens de site</dt>
			<dd>
				{#if topo?.links.length === 1}
					{@const l = topo.links[0]}{l.site_ids.map(siteName).join(' ↔ ')} · coût {l.cost} · {interval(l.repl_interval)}
				{:else if topo?.links.length}{topo.links.length} liens{:else}—{/if}
			</dd>
			<dt>Calcul</dt><dd>KCC automatique</dd>
		</dl>
	</section>
	<section class="card pad">
		<h2>SYSVOL</h2>
		<dl class="kv">
			<dt>Source</dt><dd>{primary?.hostname ?? '—'} (contrôleur principal)</dd>
			<dt>Méthode</dt><dd>rsync chiffré (TLS) par le compagnon</dd>
			{#each controllers.filter((c) => c.health.sysvol?.role === 'target') as c (c.id)}
				{@const s = c.health.sysvol}
				<dt>{c.hostname}</dt>
				<dd>
					{#if s?.ok}<span class="ok-text">{s.last_sync ? formatDate(s.last_sync) : 'à jour'}</span>
					{:else}<span class="bad-text">Échec{s?.error ? ` : ${s.error}` : ''}</span>{/if}
				</dd>
			{:else}
				<dt>Dernière copie</dt><dd class="muted">aucun réplica</dd>
			{/each}
		</dl>
	</section>
	<section class="card pad">
		<h2>Rôles FSMO</h2>
		<dl class="kv">
			<dt>Détenteur</dt><dd>{holder?.hostname ?? '—'}</dd>
			<dt>Rôles</dt><dd>{holder ? held(holder) : 0} / 5</dd>
			{#if holder}
				{@const job = lastJob(holder, 'fsmo_transfer')}
				{#if job?.status === 'failed'}<dt>Dernier transfert</dt><dd class="bad-text">{job.error}</dd>{/if}
			{/if}
		</dl>
		{#if canWrite}
			<div class="row" style="margin-top: 10px">
				{#each active.filter((c) => c.id !== holder?.id) as c (c.id)}
					{@const pending = c.jobs.some((j) => j.kind === 'fsmo_transfer' && ['pending', 'running'].includes(j.status))}
					<button type="button" class="btn sm" disabled={busy || pending} onclick={() => { fsmoTo = c; code = ''; fError = ''; }}>
						{pending ? `Transfert vers ${c.hostname} en cours…` : `Transférer vers ${c.hostname}…`}
					</button>
				{/each}
			</div>
		{/if}
	</section>
</div>

<div class="row tools">
	<div class="pills" role="tablist">
		<button type="button" role="tab" aria-selected={tab === 'repl'} class="pill" class:on={tab === 'repl'} onclick={() => (tab = 'repl')}>
			Réplication · {failing} en erreur
		</button>
		<button type="button" role="tab" aria-selected={tab === 'sites'} class="pill" class:on={tab === 'sites'} onclick={() => (tab = 'sites')}>
			Sites et sous-réseaux
		</button>
	</div>
	{#if tab === 'sites' && canWrite && topo}
		<div class="row">
			<button type="button" class="btn sm" onclick={() => open('site')}>+ Site</button>
			<button type="button" class="btn sm" onclick={() => open('link', { site_ids: [] })}>+ Lien de site</button>
			<button type="button" class="btnp sm" onclick={() => open('subnet')}>+ Sous-réseau</button>
		</div>
	{/if}
</div>

{#if tab === 'repl'}
	<section class="card" style="overflow-x: auto">
		<table class="t" style="min-width: 820px">
			<thead><tr><th>Source</th><th>Destination</th><th>Partitions</th><th>Dernière réplication</th><th>État</th><th></th></tr></thead>
			<tbody>
				{#each rows as r (r.dest.id + r.partner)}
					{@const job = lastJob(r.dest, 'replicate')}
					<tr>
						<td><b>{r.partner.toLowerCase()}</b></td>
						<td><b>{r.dest.hostname}</b></td>
						<td class="small">{r.parts.join(', ')}</td>
						<td class="small">{r.last ? formatDate(r.last) : '—'}</td>
						<td>
							{#if r.ok}<span class="chip ok">OK</span>
							{:else}<span class="chip bad">Échec{r.failures ? ` · ${r.failures} essai(s)` : ''}</span>
								{#if r.errors.length}<div class="muted small">{r.errors.join(' · ')}</div>{/if}{/if}
							{#if job?.status === 'failed' && !r.pending}<div class="small bad-text">Réplication forcée en échec : {job.error}</div>{/if}
						</td>
						<td class="actions">
							{#if r.pending}<span class="chip accent">Réplication demandée…</span>
							{:else if canWrite && r.dest.status === 'active'}
								<button type="button" class="btn sm" disabled={busy} onclick={() => replicate(r)}>Forcer la réplication</button>
							{/if}
						</td>
					</tr>
				{:else}
					<tr><td colspan="6" class="muted">{controllers.length > 1 ? 'Aucun lien de réplication remonté par les compagnons pour l’instant.' : 'Un seul contrôleur : aucune réplication. Ajoutez un réplica depuis Contrôleurs de domaine.'}</td></tr>
				{/each}
			</tbody>
		</table>
	</section>
{:else if !topo}
	<div class="alert info">L’annuaire n’est pas encore installé.</div>
{:else}
	<section class="card list" style="overflow-x: auto">
		<h2 class="th">Sites</h2>
		<table class="t">
			<thead><tr><th>Site</th><th>Contrôleurs</th><th>Sous-réseaux</th><th></th></tr></thead>
			<tbody>
				{#each topo.sites as s (s.id)}
					<tr>
						<td><b>{s.name}</b>{#if s.description}<div class="muted small">{s.description}</div>{/if}</td>
						<td>{s.servers.map((x) => x.name.toLowerCase()).join(', ') || '—'}</td>
						<td class="mono small">{subnetsOf(s).map((n) => n.prefix).join(', ') || '—'}</td>
						<td class="actions">
							{#if canWrite}
								<button type="button" class="btn sm" onclick={() => open('site', { id: s.id, name: s.name, description: s.description })}>Modifier</button>
								<button type="button" class="btn sm danger" disabled={s.servers.length > 0 || subnetsOf(s).length > 0}
									title={s.servers.length || subnetsOf(s).length ? 'Déplacez d’abord ses contrôleurs et sous-réseaux' : ''}
									onclick={() => (deleting = { kind: 'site', id: s.id, name: s.name })}>Supprimer</button>
							{/if}
						</td>
					</tr>
				{/each}
			</tbody>
		</table>
	</section>

	<section class="card list" style="overflow-x: auto">
		<h2 class="th">Sous-réseaux</h2>
		<table class="t">
			<thead><tr><th>Sous-réseau</th><th>Site</th><th>Emplacement</th><th>Contrôleurs du site</th><th></th></tr></thead>
			<tbody>
				{#each topo.subnets as n (n.id)}
					{@const s = topo.sites.find((x) => x.id === n.site_id)}
					<tr>
						<td class="mono">{n.prefix}{#if n.description}<div class="muted small" style="font-family: inherit">{n.description}</div>{/if}</td>
						<td><b>{s?.name ?? '—'}</b></td>
						<td>{n.location || '—'}</td>
						<td>{s?.servers.map((x) => x.name.toLowerCase()).join(', ') || '—'}</td>
						<td class="actions">
							{#if canWrite}
								<button type="button" class="btn sm" onclick={() => editSubnet(n)}>Modifier</button>
								<button type="button" class="btn sm danger" onclick={() => (deleting = { kind: 'subnet', id: n.id, name: n.prefix })}>Supprimer</button>
							{/if}
						</td>
					</tr>
				{:else}
					<tr><td colspan="5" class="muted">Aucun sous-réseau : les postes utilisent n’importe quel contrôleur. Associez chaque réseau à son site.</td></tr>
				{/each}
			</tbody>
		</table>
	</section>

	<section class="card list" style="overflow-x: auto">
		<h2 class="th">Liens de site</h2>
		<table class="t">
			<thead><tr><th>Lien</th><th>Sites</th><th>Coût</th><th>Intervalle</th><th></th></tr></thead>
			<tbody>
				{#each topo.links as l (l.id)}
					<tr>
						<td><b>{l.name}</b>{#if l.description}<div class="muted small">{l.description}</div>{/if}</td>
						<td>{l.site_ids.map(siteName).join(' ↔ ') || '—'}</td>
						<td>{l.cost}</td>
						<td>{interval(l.repl_interval)}</td>
						<td class="actions">
							{#if canWrite}
								<button type="button" class="btn sm" onclick={() => editLink(l)}>Modifier</button>
								<button type="button" class="btn sm danger" onclick={() => (deleting = { kind: 'link', id: l.id, name: l.name })}>Supprimer</button>
							{/if}
						</td>
					</tr>
				{/each}
			</tbody>
		</table>
	</section>

	<section class="card list" style="overflow-x: auto">
		<h2 class="th">Contrôleurs</h2>
		<table class="t">
			<thead><tr><th>Contrôleur</th><th>Site</th><th></th></tr></thead>
			<tbody>
				{#each placed as p (p.host)}
					<tr>
						<td><b>{p.name.toLowerCase()}</b> <span class="muted small mono">{p.host}</span></td>
						<td>{p.site.name}</td>
						<td class="actions">
							{#if canWrite && topo.sites.length > 1}
								<button type="button" class="btn sm" onclick={() => open('move', { host: p.host, site_id: p.site.id })}>Changer de site</button>
							{/if}
						</td>
					</tr>
				{/each}
			</tbody>
		</table>
	</section>
{/if}

{#if form}
	{@const f = form}
	<Modal title={titles[f.kind][f.id ? 1 : 0]} onclose={() => (form = null)}>
		<form class="stack" novalidate onsubmit={submit}>
			{#if f.kind === 'site'}
				<label class="field">
					Nom
					<input class="inp" bind:value={f.name} placeholder="Agence-Nord" autocomplete="off" spellcheck="false" />
					<span class="muted small">Lettres, chiffres et tirets, sans espace (63 caractères au plus).</span>
					{#if fieldErr.name}<span class="ferr">{fieldText('name')}</span>{/if}
				</label>
				<label class="field">
					Description
					<input class="inp" bind:value={f.description} autocomplete="off" />
				</label>
				{#if f.id}<p class="muted small">Les liens de site suivent le nouveau nom.</p>{/if}
			{:else if f.kind === 'subnet'}
				<label class="field">
					Sous-réseau
					<input class="inp mono" bind:value={f.prefix} placeholder="192.0.2.0/24" autocomplete="off" spellcheck="false" />
					<span class="muted small">IPv4 ou IPv6, notation CIDR.</span>
					{#if fieldErr.prefix}<span class="ferr">{fieldText('prefix')}</span>{/if}
				</label>
				<label class="field">
					Site
					<select class="inp" bind:value={f.site_id}>
						{#each topo?.sites ?? [] as s (s.id)}<option value={s.id}>{s.name}</option>{/each}
					</select>
					{#if fieldErr.site_id}<span class="ferr">{fieldText('site_id')}</span>{/if}
				</label>
				<label class="field">
					Emplacement (facultatif)
					<input class="inp" bind:value={f.location} placeholder="Bâtiment B" autocomplete="off" />
					{#if fieldErr.location}<span class="ferr">{fieldText('location')}</span>{/if}
				</label>
				<label class="field">
					Description (facultatif)
					<input class="inp" bind:value={f.description} autocomplete="off" />
				</label>
			{:else if f.kind === 'link'}
				<label class="field">
					Nom
					<input class="inp" bind:value={f.name} placeholder="Siege-Agence" autocomplete="off" spellcheck="false" />
					{#if fieldErr.name}<span class="ferr">{fieldText('name')}</span>{/if}
				</label>
				<fieldset class="stack">
					<legend>Sites reliés</legend>
					{#each topo?.sites ?? [] as s (s.id)}
						<label class="check"><input type="checkbox" value={s.id} bind:group={f.site_ids} /> {s.name}</label>
					{/each}
					{#if fieldErr.site_ids}<span class="ferr">{fieldText('site_ids')}</span>{/if}
				</fieldset>
				<div class="g2">
					<label class="field">
						Coût
						<input class="inp" type="number" min="1" max="32767" inputmode="numeric" bind:value={f.cost} />
						<span class="muted small">Le chemin le moins coûteux est préféré (1 à 32 767).</span>
						{#if fieldErr.cost}<span class="ferr">{fieldText('cost')}</span>{/if}
					</label>
					<label class="field">
						Intervalle (minutes)
						<input class="inp" type="number" min="15" max="10080" step="15" inputmode="numeric" bind:value={f.repl_interval} />
						<span class="muted small">De 15 min à 7 jours, par pas de 15 min.</span>
						{#if fieldErr.repl_interval}<span class="ferr">{fieldText('repl_interval')}</span>{/if}
					</label>
				</div>
				<label class="field">
					Description (facultatif)
					<input class="inp" bind:value={f.description} autocomplete="off" />
				</label>
			{:else}
				<p class="small" style="margin: 0">
					<b>{short(f.host)}</b> sera placé dans le site choisi. Les postes des sous-réseaux de ce site l’utiliseront en priorité ; la réplication suit
					les liens de site.
				</p>
				<label class="field">
					Site
					<select class="inp" bind:value={f.site_id}>
						{#each topo?.sites ?? [] as s (s.id)}<option value={s.id}>{s.name}</option>{/each}
					</select>
				</label>
			{/if}
			{#if formError}<div class="alert error">{formError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (form = null)}>Annuler</button>
				<button type="submit" class="btnp" disabled={busy}>{f.kind === 'move' ? 'Déplacer' : f.id ? 'Enregistrer' : 'Créer'}</button>
			</div>
		</form>
	</Modal>
{/if}

{#if deleting}
	{@const d = deleting}
	<Modal title={`Supprimer « ${d.name} »`} onclose={() => (deleting = null)}>
		<div class="stack">
			<p class="small" style="margin: 0">
				{#if d.kind === 'site'}Le site est retiré de l’annuaire et de ses liens de site.
				{:else if d.kind === 'subnet'}Les postes de ce réseau ne seront plus rattachés à un site : ils utiliseront n’importe quel contrôleur.
				{:else}Les sites de ce lien ne répliqueront plus par lui. Refusé s’il isole un site qui contient des contrôleurs.{/if}
			</p>
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (deleting = null)}>Annuler</button>
				<button type="button" class="btn danger" disabled={busy} onclick={remove}>Supprimer</button>
			</div>
		</div>
	</Modal>
{/if}

{#if fsmoTo}
	{@const c = fsmoTo}
	<Modal title="Transférer les rôles FSMO" onclose={() => (fsmoTo = null)}>
		<form class="stack" onsubmit={transfer}>
			<p class="small" style="margin: 0">
				Les cinq rôles ({mainRoles.map((r) => roleLabels[r]).join(', ')}) passent sur <b>{c.hostname}</b>, par son compagnon. À faire avant une
				maintenance longue de {holder?.hostname ?? 'leur détenteur'}, qui doit rester joignable pendant le transfert. La source de SYSVOL reste le
				contrôleur principal de LibreDS.
			</p>
			<p class="small" style="margin: 0">Confirmez avec un code de votre application d’authentification (ou un code de secours) :</p>
			<CodeInput bind:value={code} recovery autosubmit={false} disabled={busy} label="Code de vérification" />
			{#if fError}<div class="alert error">{fError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (fsmoTo = null)}>Annuler</button>
				<button type="submit" class="btnp" disabled={busy || !code.trim()}>Transférer</button>
			</div>
		</form>
	</Modal>
{/if}

<style>
	.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 12px; margin-bottom: 16px; }
	.pad { padding: 14px 16px; }
	.pad h2 { margin: 0 0 8px; font-size: 14px; }
	.kv { display: grid; grid-template-columns: max-content 1fr; gap: 6px 16px; margin: 0; font-size: 13px; }
	.kv dt { color: var(--muted); }
	.kv dd { margin: 0; text-align: right; overflow-wrap: anywhere; }
	.ok-text { color: var(--success, #067647); font-weight: 600; }
	.bad-text { color: var(--danger); }
	.tools { justify-content: space-between; margin-bottom: 12px; flex-wrap: wrap; }
	.pills { display: flex; flex-wrap: wrap; gap: 6px; }
	.pill { font: inherit; font-size: 13px; border: 1px solid var(--border); background: var(--surface); border-radius: 999px; padding: 5px 12px; cursor: pointer; color: var(--text); }
	.pill.on { background: var(--accent-bg); border-color: #c7d2fe; color: var(--link); font-weight: 600; }
	.list + .list { margin-top: 12px; }
	.th { font-size: 14px; margin: 0; padding: 14px 16px 6px; }
	.actions { text-align: right; white-space: nowrap; }
	fieldset { border: 0; padding: 0; margin: 0; }
	.ferr { color: var(--danger); font-size: 12px; font-weight: 400; }
	legend { font-weight: 600; margin-bottom: 4px; }
	.check { display: flex; gap: 8px; align-items: center; }
	.g2 { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
	@media (max-width: 560px) { .g2 { grid-template-columns: 1fr; } }
</style>
