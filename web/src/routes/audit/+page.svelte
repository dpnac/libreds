<script lang="ts">
	import { api, type AuditEvent } from '#lib/api.ts';
	import { actionLabels, errorMessage, failureReasons, formatDate } from '#lib/i18n.ts';

	let events = $state<AuditEvent[]>([]);
	let nextBefore = $state<number | null>(null);
	let q = $state('');
	let action = $state('');
	let outcome = $state('');
	let error = $state('');
	let selected = $state<AuditEvent | null>(null);

	const categories = [
		{ value: '', label: 'Toutes les actions' },
		{ value: 'auth.', label: 'Connexions et sécurité du compte' },
		{ value: 'admin.', label: 'Administrateurs' },
		{ value: 'setup.', label: 'Installation' }
	];

	function query(before?: number): string {
		const p = new URLSearchParams({ limit: '50' });
		if (q.trim()) p.set('q', q.trim());
		if (action) p.set('action', action);
		if (outcome) p.set('outcome', outcome);
		if (before) p.set('before', String(before));
		return '/audit?' + p.toString();
	}

	async function load(more = false) {
		error = '';
		try {
			const r = await api<{ events: AuditEvent[]; next_before?: number }>('GET', query(more ? (nextBefore ?? undefined) : undefined));
			events = more ? [...events, ...r.events] : r.events;
			nextBefore = r.next_before ?? null;
		} catch (e) {
			error = errorMessage(e);
		}
	}

	// Reload when a filter changes (debounced for the search box).
	$effect(() => {
		void action;
		void outcome;
		void q;
		const t = setTimeout(() => load(), 250);
		return () => clearTimeout(t);
	});

	function describe(e: AuditEvent): string {
		const reason = e.details?.reason as string | undefined;
		return reason ? (failureReasons[reason] ?? reason) : '';
	}

	const json = (v: unknown) => JSON.stringify(v, null, 2);

	// Fields whose value differs between before and after (timestamps of
	// the change itself left out).
	function changes(e: AuditEvent): { key: string; before: string; after: string }[] {
		const b = e.before, a = e.after;
		const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
		if (!isObj(b) || !isObj(a)) return [];
		const show = (v: unknown): string => {
			if (v === undefined || v === null || v === '') return '—';
			if (typeof v === 'boolean') return v ? 'oui' : 'non';
			if (Array.isArray(v)) return v.length === 0 ? '—' : v.map((x) => (typeof x === 'string' ? x : JSON.stringify(x))).join(', ');
			return typeof v === 'string' ? v : JSON.stringify(v);
		};
		const keys = [...new Set([...Object.keys(b), ...Object.keys(a)])].filter((k) => k !== 'updated_at' && k !== 'changed');
		return keys
			.filter((k) => JSON.stringify(b[k]) !== JSON.stringify(a[k]))
			.map((k) => ({ key: k, before: show(b[k]), after: show(a[k]) }));
	}
</script>

<svelte:head><title>Journal d’audit — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<h1>Journal d’audit</h1>
		<p>Toutes les actions d’administration : qui, quoi, quand, avant et après.</p>
	</div>
</div>

<div class="row" style="gap: 12px">
	<input class="inp" style="flex: 1 1 240px; max-width: 360px" placeholder="Rechercher (acteur, cible, action)…" bind:value={q} />
	<select class="inp" style="width: auto" bind:value={action} aria-label="Catégorie">
		{#each categories as c (c.value)}<option value={c.value}>{c.label}</option>{/each}
	</select>
	<select class="inp" style="width: auto" bind:value={outcome} aria-label="Résultat">
		<option value="">Tous les résultats</option>
		<option value="success">Succès</option>
		<option value="failure">Échec</option>
	</select>
</div>

{#if error}<div class="alert error">{error}</div>{/if}

<div class="row" style="gap: 24px; align-items: flex-start">
	<section class="card" style="flex: 3 1 560px; min-width: 0; overflow-x: auto">
		<table class="t">
			<thead><tr><th>Date</th><th>Acteur</th>{#if !selected}<th>Action</th>{/if}<th>Cible</th><th>Résultat</th>{#if !selected}<th class="hide-m">IP</th>{/if}</tr></thead>
			<tbody>
				{#each events as e (e.id)}
					<tr class="clickable" class:sel={selected?.id === e.id} onclick={() => (selected = e)}>
						<td class="small" style="white-space: nowrap">{formatDate(e.occurred_at)}</td>
						<td>{e.actor_name}</td>
						{#if !selected}<td>{actionLabels[e.action] ?? e.action}</td>{/if}
						<td>{e.target_name ?? ''}</td>
						<td>
							{#if e.outcome === 'success'}<span class="chip ok">Succès</span>{:else}<span class="chip bad" title={describe(e)}>Échec</span>{/if}
						</td>
						{#if !selected}<td class="hide-m mono small">{e.actor_ip ?? ''}</td>{/if}
					</tr>
				{:else}
					<tr><td colspan={selected ? 4 : 6} class="muted">Aucun événement.</td></tr>
				{/each}
			</tbody>
		</table>
		{#if nextBefore}
			<div style="padding: 12px 16px"><button type="button" class="btn sm" onclick={() => load(true)}>Charger plus</button></div>
		{/if}
	</section>

	{#if selected}
		<!-- The action and the address move here: the list keeps its width. -->
		<section class="card pad stack detail" style="flex: 2 1 320px; min-width: 0">
			<div class="row" style="justify-content: space-between">
				<h2>{actionLabels[selected.action] ?? selected.action}</h2>
				<button type="button" class="lnk" onclick={() => (selected = null)}>Fermer</button>
			</div>
			<dl class="kv small">
				<dt>Date</dt><dd>{formatDate(selected.occurred_at)}</dd>
				<dt>Acteur</dt><dd>{selected.actor_name}</dd>
				<dt>Action</dt><dd class="mono">{selected.action}</dd>
				{#if selected.target_name}<dt>Cible</dt><dd>{selected.target_type} · {selected.target_name}</dd>{/if}
				<dt>Résultat</dt><dd>{selected.outcome === 'success' ? 'Succès' : 'Échec'}{#if describe(selected)} ({describe(selected)}){/if}</dd>
				{#if selected.actor_ip}<dt>Adresse IP</dt><dd class="mono">{selected.actor_ip}</dd>{/if}
				{#if selected.request_id}<dt>Requête</dt><dd class="mono">{selected.request_id}</dd>{/if}
				{#if selected.user_agent}<dt>Navigateur</dt><dd>{selected.user_agent}</dd>{/if}
			</dl>
			{#if changes(selected).length > 0}
				<div>
					<div class="small" style="font-weight: 600; margin-bottom: 4px">Modifications</div>
					<table class="t small changes">
						<thead><tr><th>Champ</th><th>Avant</th><th>Après</th></tr></thead>
						<tbody>
							{#each changes(selected) as c (c.key)}
								<tr><td class="mono key">{c.key}</td><td>{c.before}</td><td>{c.after}</td></tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
			{#if selected.before !== undefined}<div><div class="small" style="font-weight: 600; margin-bottom: 4px">Avant</div><pre class="json">{json(selected.before)}</pre></div>{/if}
			{#if selected.after !== undefined}<div><div class="small" style="font-weight: 600; margin-bottom: 4px">Après</div><pre class="json">{json(selected.after)}</pre></div>{/if}
			{#if selected.details}<div><div class="small" style="font-weight: 600; margin-bottom: 4px">Détails</div><pre class="json">{json(selected.details)}</pre></div>{/if}
		</section>
	{/if}
</div>

<style>
	.kv { display: grid; grid-template-columns: max-content 1fr; gap: 6px 16px; margin: 0; }
	.kv dt { color: var(--muted); }
	.kv dd { margin: 0; word-break: break-word; }
	.detail { position: sticky; top: 16px; max-height: calc(100vh - 32px); overflow-y: auto; }
	.changes td { vertical-align: top; overflow-wrap: anywhere; }
	.changes td.key { white-space: nowrap; overflow-wrap: normal; }
</style>
