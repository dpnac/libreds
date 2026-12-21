<script lang="ts">
	// Integrated API explorer: every operation of the OpenAPI description,
	// searchable, with the permission it needs, its schemas, and a form to
	// call it with the administrator's session.
	import { onMount } from 'svelte';
	import { can } from '#lib/session.svelte.ts';
	import Schema from './Schema.svelte';
	import Try from './Try.svelte';
	import { accessLabels, fold, inline, jsonSchema, operations, type Access, type Operation, type Spec } from './openapi.ts';

	let spec = $state<Spec | null>(null);
	let ops = $state<Operation[]>([]);
	let loadError = $state('');
	let q = $state('');
	let tag = $state('');
	let accessFilter = $state<'' | Access>('');
	let mine = $state(false);
	let open = $state('');
	let allowWrite = $state(false);

	onMount(async () => {
		try {
			const res = await fetch('/api/openapi.json', { credentials: 'same-origin' });
			if (!res.ok) throw new Error(String(res.status));
			spec = (await res.json()) as Spec;
			ops = operations(spec);
			const k = new URLSearchParams(location.search).get('op');
			if (k && ops.some((o) => o.key === k)) {
				open = k;
				setTimeout(() => document.getElementById('op-' + k)?.scrollIntoView({ block: 'start' }), 50);
			}
		} catch {
			loadError = 'La description de l’API n’a pas pu être chargée.';
		}
	});

	const tags = $derived([...new Set(ops.map((o) => o.tag))]);
	const tagInfo = $derived(new Map((spec?.tags ?? []).map((t) => [t.name, t.description ?? ''])));
	const allowed = (o: Operation) =>
		o.access === 'public' || (o.access === 'admin' && (!o.op['x-permission'] || can(o.op['x-permission'])));
	const filtered = $derived.by(() => {
		const words = fold(q).split(/\s+/).filter(Boolean);
		return ops.filter(
			(o) => (!tag || o.tag === tag) && (!accessFilter || o.access === accessFilter) && (!mine || allowed(o)) && words.every((w) => o.search.includes(w))
		);
	});
	const grouped = $derived.by(() => {
		const m = new Map<string, Operation[]>();
		for (const o of filtered) m.set(o.tag, [...(m.get(o.tag) ?? []), o]);
		return [...m.entries()];
	});

	function toggle(o: Operation) {
		open = open === o.key ? '' : o.key;
		const u = new URL(location.href);
		if (open) u.searchParams.set('op', open);
		else u.searchParams.delete('op');
		history.replaceState(history.state, '', u);
	}

	const methodChip: Record<string, string> = { GET: 'ok', POST: 'accent', PUT: 'warn', PATCH: 'warn', DELETE: 'bad' };
	const paragraphs = (t: string) => t.trim().split(/\n\s*\n/);
</script>

{#snippet rich(text: string)}
	{#each paragraphs(text) as para, i (i)}
		<p class="para">{#each inline(para) as part, j (j)}{#if part.code}<code>{part.text}</code>{:else}{part.text}{/if}{/each}</p>
	{/each}
{/snippet}

{#if loadError}
	<div class="alert error">{loadError}</div>
{:else if !spec}
	<p class="muted">Chargement de la description…</p>
{:else}
	<div class="card pad stack">
		<div class="filters">
			<input class="inp" type="search" bind:value={q} placeholder="Rechercher : chemin, action, permission (users.read)…" aria-label="Rechercher une route" />
			<select class="inp" bind:value={tag} aria-label="Domaine">
				<option value="">Tous les domaines</option>
				{#each tags as t (t)}<option value={t}>{t}</option>{/each}
			</select>
			<select class="inp" bind:value={accessFilter} aria-label="Accès">
				<option value="">Tous les accès</option>
				{#each Object.entries(accessLabels) as [k, label] (k)}<option value={k}>{label}</option>{/each}
			</select>
		</div>
		<div class="row between">
			<label class="row check small"><input type="checkbox" bind:checked={mine} /> Seulement les routes que je peux appeler</label>
			<label class="row check small">
				<input type="checkbox" bind:checked={allowWrite} />
				<span>Autoriser les requêtes de modification <span class="muted">(POST, PUT, PATCH, DELETE : réelles et tracées dans l’audit)</span></span>
			</label>
		</div>
		<div class="muted small">{filtered.length} route{filtered.length > 1 ? 's' : ''} sur {ops.length} · API {spec.info.version}</div>
	</div>

	{#each grouped as [t, list] (t)}
		<section class="group">
			<h2>{t} <span class="muted small">{list.length}</span></h2>
			{#if tagInfo.get(t)}<p class="muted small tagdesc">{tagInfo.get(t)}</p>{/if}
			<div class="card ops">
				{#each list as o (o.key)}
					{@const perm = o.op['x-permission']}
					<div class="op" class:open={open === o.key} id={'op-' + o.key}>
						<button type="button" class="head" aria-expanded={open === o.key} onclick={() => toggle(o)}>
							<span class="chip method {methodChip[o.method] ?? ''}">{o.method}</span>
							<code class="path">{o.path}</code>
							<span class="summary">{o.op.summary ?? ''}</span>
							<span class="tags">
								{#if o.access !== 'admin'}<span class="chip">{o.access === 'public' ? 'publique' : accessLabels[o.access]}</span>{/if}
								{#if perm}<span class="chip {can(perm) ? 'ok' : ''}" title={can(perm) ? 'Permission accordée' : 'Permission non accordée'}>{perm}</span>{/if}
							</span>
						</button>
						{#if open === o.key}
							<div class="body stack">
								<dl class="kv">
									<dt>Accès</dt>
									<dd>
										{accessLabels[o.access]}
										{#if perm}· permission <code>{perm}</code> — {can(perm) ? 'accordée' : 'non accordée'}{/if}
										{#if o.op['x-stages']}· étapes de connexion : {o.op['x-stages'].join(', ')}{/if}
										{#if o.op['x-user-stages']}· étapes : {o.op['x-user-stages'].join(', ')}{/if}
									</dd>
									{#if o.op.operationId}<dt>Identifiant</dt><dd><code>{o.op.operationId}</code></dd>{/if}
								</dl>
								{#if o.op.description}<div class="desc">{@render rich(o.op.description)}</div>{/if}

								{#if o.params.length}
									<h3>Paramètres</h3>
									<table class="t small">
										<thead><tr><th>Nom</th><th>Où</th><th>Type</th><th>Description</th></tr></thead>
										<tbody>
											{#each o.params as p (p.in + p.name)}
												<tr>
													<td><code>{p.name}</code>{#if p.required || p.in === 'path'} <span class="chip warn">requis</span>{/if}</td>
													<td>{p.in === 'path' ? 'chemin' : p.in === 'query' ? 'requête' : p.in}</td>
													<td class="mono">{p.schema?.type ?? ''}{p.schema?.format ? ` (${p.schema.format})` : ''}</td>
													<td>{p.description ?? ''}{#if p.schema?.enum} — {p.schema.enum.join(', ')}{/if}</td>
												</tr>
											{/each}
										</tbody>
									</table>
								{/if}

								{#if o.op.requestBody}
									{@const bs = jsonSchema(o.op.requestBody.content)}
									<h3>Corps de la requête {#if o.op.requestBody.required}<span class="chip warn">requis</span>{/if}</h3>
									{#if o.op.requestBody.description}<p class="muted small para">{o.op.requestBody.description}</p>{/if}
									{#if bs}<Schema schema={bs} {spec} />{:else}<p class="muted small">{Object.keys(o.op.requestBody.content ?? {}).join(', ')}</p>{/if}
								{/if}

								<h3>Réponses</h3>
								<div class="responses">
									{#each Object.entries(o.op.responses ?? {}) as [code, r] (code)}
										{@const resolved = r.$ref ? spec.components?.responses?.[r.$ref.split('/').pop() ?? ''] : r}
										{@const rs = jsonSchema(resolved?.content)}
										<details open={code.startsWith('2') && !!rs}>
											<summary>
												<span class="chip {code.startsWith('2') ? 'ok' : code.startsWith('4') ? 'warn' : 'bad'}">{code}</span>
												<span class="small">{resolved?.description ?? ''}</span>
											</summary>
											{#if rs}<div class="resp"><Schema schema={rs} {spec} /></div>{/if}
										</details>
									{/each}
								</div>

								<h3>Essayer</h3>
								<Try {o} {spec} {allowWrite} />
							</div>
						{/if}
					</div>
				{/each}
			</div>
		</section>
	{:else}
		<p class="muted">Aucune route ne correspond.</p>
	{/each}
{/if}

<style>
	.filters { display: grid; grid-template-columns: 2fr 1fr 1fr; gap: 10px; }
	@media (max-width: 760px) { .filters { grid-template-columns: 1fr; } }
	.between { justify-content: space-between; }
	.check { align-items: flex-start; flex-wrap: nowrap; }
	.group { margin-top: 22px; }
	.group h2 { font-size: 16px; margin: 0 0 4px; }
	.tagdesc { margin: 0 0 8px; max-width: 900px; white-space: pre-line; }
	.ops { overflow: hidden; }
	.op { border-bottom: 1px solid var(--line); }
	.op:last-child { border-bottom: 0; }
	.op.open { background: #fcfcfd; }
	.head { all: unset; box-sizing: border-box; width: 100%; display: grid; grid-template-columns: 70px minmax(180px, auto) 1fr auto; gap: 10px; align-items: center; padding: 10px 16px; cursor: pointer; }
	.head:hover { background: #f5f7ff; }
	.head:focus-visible { outline: 2px solid #c7d2fe; outline-offset: -2px; }
	@media (max-width: 760px) { .head { grid-template-columns: 64px 1fr; } .summary, .tags { grid-column: 1 / -1; } }
	.method { font-family: var(--mono); text-align: center; }
	.path { font-size: 13px; overflow-wrap: anywhere; }
	.summary { font-size: 13px; color: #344054; }
	.tags { display: flex; gap: 4px; flex-wrap: wrap; justify-content: flex-end; }
	.tags .chip { font-family: var(--mono); font-size: 11px; }
	.body { padding: 4px 16px 18px; }
	.body h3 { font-size: 14px; margin: 6px 0 0; }
	.kv { display: grid; grid-template-columns: 110px 1fr; gap: 4px 12px; margin: 0; font-size: 13px; }
	.kv dt { color: var(--muted); }
	.kv dd { margin: 0; }
	.desc { font-size: 13px; color: #344054; }
	.para { margin: 0 0 6px; white-space: pre-line; }
	.responses { display: grid; gap: 6px; }
	.responses summary { cursor: pointer; display: flex; gap: 8px; align-items: center; }
	.resp { padding: 8px 0 4px 14px; border-left: 2px solid var(--line); margin: 6px 0 0 6px; }
</style>
