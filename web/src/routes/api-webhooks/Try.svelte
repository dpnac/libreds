<script lang="ts">
	// "Essayer": calls one operation with the administrator's own session.
	// Reads are sent at once; a change needs the page's switch first.
	import { example, jsonSchema, shell, type Operation, type Spec } from './openapi.ts';

	let { o, spec, allowWrite }: { o: Operation; spec: Spec; allowWrite: boolean } = $props();

	const pathParams = $derived(o.params.filter((p) => p.in === 'path'));
	const queryParams = $derived(o.params.filter((p) => p.in === 'query'));
	const bodySchema = $derived(jsonSchema(o.op.requestBody?.content));
	const write = $derived(o.method !== 'GET');

	let values = $state<Record<string, string>>({});
	// svelte-ignore state_referenced_locally
	let body = $state(bodySchema ? JSON.stringify(example(spec, bodySchema), null, 2) : '');
	let result = $state<{ status: number; ms: number; type: string; text: string; binary: boolean } | null>(null);
	let error = $state('');
	let sending = $state(false);
	let copied = $state(false);

	const missing = $derived(pathParams.filter((p) => !(values[p.name] ?? '').trim()).map((p) => p.name));
	const url = $derived.by(() => {
		let path = o.path;
		for (const p of pathParams) {
			const v = (values[p.name] ?? '').trim();
			path = path.replace(`{${p.name}}`, v ? encodeURIComponent(v) : `{${p.name}}`);
		}
		const q = new URLSearchParams();
		for (const p of queryParams) {
			const v = (values[p.name] ?? '').trim();
			if (v) q.set(p.name, v);
		}
		const qs = q.toString();
		return '/api/v1' + path + (qs ? '?' + qs : '');
	});
	const curl = $derived.by(() => {
		const parts = [`curl -sS -X ${o.method} ${shell(location.origin + url)}`];
		if (o.access !== 'public') parts.push(`-H "Authorization: Bearer $LIBREDS_TOKEN"`);
		if (bodySchema && body.trim()) {
			parts.push(`-H 'Content-Type: application/json'`);
			let compact = body;
			try {
				compact = JSON.stringify(JSON.parse(body));
			} catch {
				// Sent as typed.
			}
			parts.push(`-d ${shell(compact)}`);
		}
		return parts.join(' \\\n  ');
	});

	async function send() {
		error = '';
		result = null;
		if (missing.length) {
			error = 'Renseignez : ' + missing.join(', ') + '.';
			return;
		}
		const init: RequestInit = { method: o.method, credentials: 'same-origin', headers: {} };
		if (bodySchema && body.trim()) {
			try {
				JSON.parse(body);
			} catch {
				error = 'Le corps n’est pas un JSON valide.';
				return;
			}
			init.headers = { 'Content-Type': 'application/json' };
			init.body = body;
		}
		sending = true;
		const t0 = performance.now();
		try {
			const res = await fetch(url, init);
			const type = res.headers.get('Content-Type') ?? '';
			const textual = type === '' || /json|text|yaml|xml/.test(type);
			let text = '';
			if (textual) {
				text = await res.text();
				if (type.includes('json') && text) {
					try {
						text = JSON.stringify(JSON.parse(text), null, 2);
					} catch {
						// Shown as received.
					}
				}
				if (text.length > 200_000) text = text.slice(0, 200_000) + '\n… (réponse tronquée)';
			} else {
				await res.body?.cancel();
			}
			result = { status: res.status, ms: Math.round(performance.now() - t0), type, text, binary: !textual };
		} catch {
			error = 'Le serveur LibreDS est injoignable.';
		} finally {
			sending = false;
		}
	}

	async function copyCurl() {
		try {
			await navigator.clipboard.writeText(curl);
			copied = true;
			setTimeout(() => (copied = false), 2000);
		} catch {
			// Clipboard refused: the command stays visible.
		}
	}

	const statusChip = (st: number) => (st < 300 ? 'ok' : st < 500 ? 'warn' : 'bad');
</script>

<div class="try stack">
	{#if o.access !== 'admin' && o.access !== 'public'}
		<div class="alert info">
			Cette route n’est pas appelée par une session d’administrateur : elle ne peut pas être essayée ici. La commande ci-dessous montre sa forme.
		</div>
	{:else if write && !allowWrite}
		<div class="alert warn">
			Requête de modification : activez « Autoriser les requêtes de modification » en haut de l’explorateur pour l’envoyer. Elle agira réellement sur
			l’instance et sera tracée dans l’audit à votre nom.
		</div>
	{/if}

	{#if pathParams.length || queryParams.length}
		<div class="params">
			{#each [...pathParams, ...queryParams] as p (p.in + p.name)}
				<label class="field">
					<span><code>{p.name}</code> <span class="muted small">{p.in === 'path' ? 'chemin, requis' : p.required ? 'requête, requis' : 'requête'}</span></span>
					{#if p.schema?.enum}
						<select class="inp" bind:value={values[p.name]}>
							<option value="">—</option>
							{#each p.schema.enum as e (String(e))}<option value={String(e)}>{String(e)}</option>{/each}
						</select>
					{:else}
						<input class="inp mono" bind:value={values[p.name]} placeholder={p.description ?? String(p.schema?.format ?? p.schema?.type ?? '')} />
					{/if}
				</label>
			{/each}
		</div>
	{/if}

	{#if bodySchema}
		<label class="field">
			<span>Corps (JSON) <span class="muted small">prérempli à partir du schéma : retirez les champs à ne pas changer</span></span>
			<textarea class="inp mono body" rows="8" bind:value={body} spellcheck="false"></textarea>
		</label>
	{/if}

	<div class="row">
		{#if o.access === 'admin' || o.access === 'public'}
			<button type="button" class={write ? 'btn danger' : 'btnp'} disabled={sending || (write && !allowWrite)} onclick={send}>
				{sending ? 'Envoi…' : write ? `Envoyer ${o.method} (modification réelle)` : 'Envoyer'}
			</button>
		{/if}
		<button type="button" class="btn sm" onclick={copyCurl}>{copied ? 'Copié' : 'Copier en curl'}</button>
		<code class="mono small url">{o.method} {url}</code>
	</div>
	{#if error}<div class="alert error">{error}</div>{/if}

	{#if result}
		<div class="result stack">
			<div class="row">
				<span class="chip {statusChip(result.status)}">HTTP {result.status}</span>
				<span class="muted small">{result.ms} ms{result.type ? ' · ' + result.type : ''}</span>
			</div>
			{#if result.binary}
				<div class="muted small">Réponse binaire (fichier) : non affichée.</div>
			{:else if result.text}
				<pre class="out">{result.text}</pre>
			{:else}
				<div class="muted small">Réponse vide.</div>
			{/if}
		</div>
	{/if}

	<details>
		<summary class="small">Commande curl (compte de service)</summary>
		<pre class="out">{curl}</pre>
		<p class="muted small" style="margin: 4px 0 0">
			<code>$LIBREDS_TOKEN</code> : jeton d’un compte de service, obtenu sur <code>/oauth2/token</code> (voir « Authentification » plus haut).
		</p>
	</details>
</div>

<style>
	.try { border-top: 1px solid var(--line); padding-top: 14px; margin-top: 4px; }
	.params { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 10px; }
	.field { display: grid; gap: 4px; font-size: 13px; font-weight: 500; }
	.body { font-size: 12px; resize: vertical; }
	.url { color: var(--muted); overflow-wrap: anywhere; }
	.out { margin: 0; background: #0f172a; color: #e2e8f0; border-radius: 8px; padding: 12px; font-size: 12px; max-height: 420px; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere; }
	details summary { cursor: pointer; color: var(--link); }
</style>
