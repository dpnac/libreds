<script lang="ts">
	// API & webhooks: how to reach the REST API, the integrated explorer of
	// its description, and the signed webhooks.
	import { onMount } from 'svelte';
	import { can } from '#lib/session.svelte.ts';
	import Explorer from './Explorer.svelte';
	import Webhooks from './Webhooks.svelte';

	let tab = $state<'api' | 'webhooks'>('api');
	onMount(() => {
		if (location.hash === '#webhooks') tab = 'webhooks';
	});
	function show(t: 'api' | 'webhooks') {
		tab = t;
		history.replaceState(history.state, '', t === 'webhooks' ? '#webhooks' : location.pathname + location.search);
	}

	const origin = typeof location === 'undefined' ? '' : location.origin;
	let copied = $state('');
	async function copy(key: string, text: string) {
		try {
			await navigator.clipboard.writeText(text);
			copied = key;
			setTimeout(() => (copied = ''), 2000);
		} catch {
			// Clipboard refused: the text stays visible.
		}
	}
	const tokenCmd = $derived(
		`curl -s -u "$CLIENT_ID:$CLIENT_SECRET" -d grant_type=client_credentials \\\n  -d 'scope=users.read' ${origin}/oauth2/token`
	);
	const callCmd = $derived(`curl -s -H "Authorization: Bearer $LIBREDS_TOKEN" ${origin}/api/v1/users`);
</script>

<svelte:head><title>API & webhooks — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<div class="muted small">Administration</div>
		<h1>API & webhooks</h1>
		<p>
			Toute la console repose sur cette API REST : scripts, automatisation et intégrations peuvent faire la même chose, avec un compte de service. Les
			webhooks signés préviennent vos outils de chaque changement.
		</p>
	</div>
</div>

<div class="seg" role="tablist" aria-label="Section">
	<button type="button" role="tab" aria-selected={tab === 'api'} class:on={tab === 'api'} onclick={() => show('api')}>
		API <span class="muted small">explorateur</span>
	</button>
	<button type="button" role="tab" aria-selected={tab === 'webhooks'} class:on={tab === 'webhooks'} onclick={() => show('webhooks')}>
		Webhooks <span class="muted small">événements signés</span>
	</button>
</div>

<div style="margin-top: 16px">
	{#if tab === 'webhooks'}
		<Webhooks />
	{:else}
		<div class="cards">
			<section class="card pad stack">
				<h2>API REST</h2>
				<dl class="kv">
					<dt>Base</dt>
					<dd class="mono">{origin}/api/v1</dd>
					<dt>Description</dt>
					<dd>
						OpenAPI 3.1 :
						<a href="/api/openapi.yaml" target="_blank" rel="noopener">YAML</a> ·
						<a href="/api/openapi.json" target="_blank" rel="noopener">JSON</a>
					</dd>
					<dt>Format</dt>
					<dd>JSON ; erreurs avec un <code>code</code> stable</dd>
				</dl>
			</section>
			<section class="card pad stack">
				<h2>Authentification</h2>
				<dl class="kv">
					<dt>Console</dt>
					<dd>votre session (utilisée par l’explorateur)</dd>
					<dt>Scripts</dt>
					<dd>
						jeton OAuth 2.0 d’un compte de service (<code>client_credentials</code>) ; ses portées sont des permissions de l’API
					</dd>
				</dl>
				{#if can('sso.read')}<a class="small" href="/sso">Comptes de service (SSO & applications)</a>{/if}
			</section>
			<section class="card pad stack">
				<h2>Exemple</h2>
				<div class="cmd">
					<div class="row between"><span class="small muted">1. Jeton</span><button type="button" class="lnk small" onclick={() => copy('t', tokenCmd)}>{copied === 't' ? 'Copié' : 'Copier'}</button></div>
					<pre>{tokenCmd}</pre>
				</div>
				<div class="cmd">
					<div class="row between"><span class="small muted">2. Appel</span><button type="button" class="lnk small" onclick={() => copy('c', callCmd)}>{copied === 'c' ? 'Copié' : 'Copier'}</button></div>
					<pre>{callCmd}</pre>
				</div>
			</section>
		</div>

		<h2 class="section">Explorateur</h2>
		<p class="muted small intro">
			Chaque route avec la permission qu’elle demande, ses paramètres et ses schémas. « Essayer » l’appelle avec votre session : les lectures
			directement, les modifications seulement après les avoir autorisées.
		</p>
		<Explorer />
	{/if}
</div>

<style>
	.seg { display: inline-flex; border: 1px solid var(--border); border-radius: 10px; background: var(--surface); padding: 3px; gap: 3px; margin-top: 14px; flex-wrap: wrap; }
	.seg button { font: inherit; font-size: 14px; font-weight: 600; border: 0; background: transparent; border-radius: 7px; padding: 7px 14px; cursor: pointer; color: var(--text); }
	.seg button.on { background: var(--accent-bg); color: var(--link); }
	.seg .small { font-weight: 400; margin-left: 4px; }
	.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 16px; }
	.cards h2 { font-size: 16px; margin: 0; }
	.kv { display: grid; grid-template-columns: 100px 1fr; gap: 6px 12px; margin: 0; font-size: 14px; }
	.kv dt { color: var(--muted); }
	.kv dd { margin: 0; min-width: 0; overflow-wrap: anywhere; }
	.between { justify-content: space-between; }
	.cmd pre { margin: 4px 0 0; background: #0f172a; color: #e2e8f0; border-radius: 8px; padding: 10px; font-size: 12px; white-space: pre-wrap; overflow-wrap: anywhere; }
	.section { font-size: 18px; margin: 28px 0 4px; }
	.intro { margin: 0 0 12px; max-width: 900px; }
</style>
