<script lang="ts">
	// One JSON schema of the OpenAPI description, as a readable tree: the
	// $refs are followed (a cycle or depth past 6 stops), required fields
	// marked, enums and examples shown.
	import Schema from './Schema.svelte';
	import { resolve, typeLabel, type JSONSchema, type Spec } from './openapi.ts';

	let { schema, spec, depth = 0, seen = [] }: { schema: JSONSchema; spec: Spec; depth?: number; seen?: string[] } = $props();

	const r = $derived(resolve(spec, schema));
	const s = $derived(r.schema);
	const loop = $derived(r.ref !== '' && seen.includes(r.ref));
	const nextSeen = $derived(r.ref ? [...seen, r.ref] : seen);
	const fields = $derived(Object.entries(s.properties ?? {}));
	const required = $derived(new Set(s.required ?? []));
	const variants = $derived(s.oneOf ?? s.anyOf ?? []);
	const items = $derived(s.items ? resolve(spec, s.items) : null);
	const extra = $derived(typeof s.additionalProperties === 'object' ? s.additionalProperties : null);

	// Nested objects open at the first level only.
	const nested = (x: JSONSchema) => {
		const t = resolve(spec, x).schema;
		const inner = t.items ? resolve(spec, t.items).schema : t;
		return !!(inner.properties || inner.oneOf || inner.anyOf || inner.allOf);
	};
</script>

{#if loop}
	<span class="muted small">voir {r.ref} plus haut</span>
{:else if depth > 6}
	<span class="muted small">…</span>
{:else}
	{#if variants.length}
		<div class="small muted">{s.oneOf ? 'Un de ces formats :' : 'Un ou plusieurs de ces formats :'}</div>
		<ul class="variants">
			{#each variants as v, i (i)}
				<li><Schema schema={v} {spec} depth={depth + 1} seen={nextSeen} /></li>
			{/each}
		</ul>
	{/if}
	{#if fields.length}
		<ul class="props">
			{#each fields as [name, p] (name)}
				{@const ps = resolve(spec, p).schema}
				<li>
					<div class="line">
						<code class="name">{name}</code>
						<span class="type mono">{typeLabel(spec, p)}</span>
						{#if required.has(name)}<span class="chip warn">requis</span>{/if}
						{#if ps.readOnly}<span class="chip">lecture seule</span>{/if}
					</div>
					{#if ps.description}<div class="desc">{ps.description}</div>{/if}
					{#if ps.enum}<div class="small muted">Valeurs : {#each ps.enum as e, i (i)}{#if i}, {/if}<code>{JSON.stringify(e)}</code>{/each}</div>{/if}
					{#if ps.example !== undefined}<div class="small muted">Exemple : <code>{JSON.stringify(ps.example)}</code></div>{/if}
					{#if nested(p)}
						<details open={depth === 0}>
							<summary class="small">Champs de {name}</summary>
							<div class="sub"><Schema schema={ps.items ?? p} {spec} depth={depth + 1} seen={nextSeen} /></div>
						</details>
					{/if}
				</li>
			{/each}
		</ul>
	{:else if items && !variants.length}
		<div class="small">Tableau de <span class="mono">{typeLabel(spec, s.items!)}</span></div>
		{#if nested(s.items!)}<div class="sub"><Schema schema={s.items!} {spec} depth={depth + 1} seen={nextSeen} /></div>{/if}
	{:else if extra}
		<div class="small">Objet : clés libres, valeurs <span class="mono">{typeLabel(spec, extra)}</span></div>
	{:else if !variants.length}
		<div class="small"><span class="mono">{typeLabel(spec, schema)}</span>{#if s.description} — {s.description}{/if}</div>
		{#if s.enum}<div class="small muted">Valeurs : {#each s.enum as e, i (i)}{#if i}, {/if}<code>{JSON.stringify(e)}</code>{/each}</div>{/if}
	{/if}
{/if}

<style>
	.props, .variants { list-style: none; margin: 0; padding: 0; display: grid; gap: 8px; }
	.variants { padding-left: 12px; border-left: 2px solid var(--line); }
	.props > li { border-bottom: 1px dashed var(--line); padding-bottom: 6px; }
	.props > li:last-child { border-bottom: 0; }
	.line { display: flex; flex-wrap: wrap; gap: 6px; align-items: baseline; }
	.name { font-weight: 600; }
	.type { color: var(--muted); font-size: 12px; }
	.desc { font-size: 13px; color: #344054; margin-top: 2px; white-space: pre-line; }
	.sub { padding-left: 14px; border-left: 2px solid var(--line); margin-top: 6px; }
	details summary { cursor: pointer; color: var(--link); margin-top: 4px; }
</style>
