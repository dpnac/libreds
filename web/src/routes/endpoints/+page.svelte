<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import { api, ApiError, type Endpoint, type EndpointsState } from '#lib/api.ts';
	import { auth, can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';
	import { dirErrorText } from '#lib/directory.ts';
	import { formatDate } from '#lib/i18n.ts';
	import Modal from '#lib/components/Modal.svelte';

	let st = $state<EndpointsState | null>(null);
	let error = $state('');
	let timer: ReturnType<typeof setTimeout> | undefined;

	const canWrite = $derived(can('settings.write'));
	const mailDomain = $derived(auth.session?.organization?.mail_domain || 'entreprise.fr');
	const adDomain = $derived(auth.session?.organization?.ad_domain || 'entreprise.lan');
	const configured = $derived(!!st && !!st.settings.email && !!st.settings.dns_api_url && st.settings.dns_api_key_set);
	const busy = $derived(!!st?.endpoints.some((e) => e.status === 'pending' || e.status === 'issuing'));

	async function load() {
		clearTimeout(timer);
		try {
			st = await api<EndpointsState>('GET', '/endpoints');
			error = '';
			if (!editing) fillForm();
		} catch (e) {
			error = dirErrorText(e);
		}
		// Follow the issuance and the deployment to the controllers.
		const waiting = busy || !!st?.controllers.some((c) => c.status === 'active' && !c.up_to_date);
		timer = setTimeout(load, waiting ? 4000 : 30000);
	}
	onMount(load);
	onDestroy(() => clearTimeout(timer));

	// ------------------------------------------------------------ table
	const services: Record<Endpoint['service'], string> = {
		console: 'Console & SSO',
		enroll: 'Enrôlement des appareils',
		api: 'API',
		custom: 'Personnalisé'
	};
	function daysLeft(e: Endpoint): number | null {
		if (!e.not_after) return null;
		return Math.floor((new Date(e.not_after).getTime() - Date.now()) / 86400000);
	}
	const expiryClass = (d: number) => (d <= 7 ? 'bad' : d <= 30 ? 'warn' : '');
	const statusChip: Record<Endpoint['status'], [string, string]> = {
		pending: ['En attente', ''],
		issuing: ['Émission en cours…', 'accent'],
		valid: ['', ''],
		failed: ['Échec', 'bad']
	};

	async function renew(e: Endpoint) {
		try {
			await api('POST', `/endpoints/${e.id}/renew`);
			toast(`${e.hostname} : nouveau certificat demandé`);
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}

	async function remove(e: Endpoint) {
		if (!window.confirm(`Supprimer le point d’entrée ${e.hostname} ? Son certificat sera retiré de toutes les consoles.`)) return;
		try {
			await api('DELETE', `/endpoints/${e.id}`);
			toast(`${e.hostname} supprimé`);
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}

	// ------------------------------------------------------------ settings
	let editing = $state(false);
	let fEmail = $state('');
	let fStaging = $state('production');
	let fURL = $state('');
	let fServer = $state('localhost');
	let fKey = $state('');
	let fError = $state('');
	let fInfo = $state('');
	let fBusy = $state(false);

	function fillForm() {
		if (!st) return;
		fEmail = st.settings.email;
		fStaging = st.settings.staging ? 'staging' : 'production';
		fURL = st.settings.dns_api_url;
		fServer = st.settings.dns_server_id || 'localhost';
		fKey = '';
	}

	async function saveSettings(e: SubmitEvent) {
		e.preventDefault();
		fError = fInfo = '';
		fBusy = true;
		try {
			const body: Record<string, unknown> = {
				email: fEmail,
				staging: fStaging === 'staging',
				dns_api_url: fURL,
				dns_server_id: fServer
			};
			if (fKey) body.dns_api_key = fKey;
			await api('PUT', '/endpoints/settings', body);
			editing = false;
			toast('Compte ACME et fournisseur DNS enregistrés');
			await load();
			await checkDNS();
		} catch (err) {
			fError = dirErrorText(err);
		} finally {
			fBusy = false;
		}
	}

	async function checkDNS() {
		fError = fInfo = '';
		try {
			await api('POST', '/endpoints/settings/check', {});
			fInfo = 'L’API du fournisseur DNS répond avec cette clé.';
		} catch (err) {
			fError = providerError(err);
		}
	}

	function providerError(err: unknown): string {
		if (err instanceof ApiError && err.code === 'dns_provider_error') {
			return `L’API du fournisseur DNS a refusé la requête : ${String(err.details?.error ?? '')}`;
		}
		return dirErrorText(err);
	}

	// ------------------------------------------------------------ creation
	let creating = $state(false);
	let nHost = $state('');
	let nService = $state<Endpoint['service']>('console');
	let nError = $state('');
	let nBusy = $state(false);

	function openCreate() {
		nHost = nError = '';
		nService = 'console';
		creating = true;
	}

	function isInternal(h: string): boolean {
		return /\.(lan|local|internal|home|corp|localdomain)$/.test(h) || h === adDomain || h.endsWith('.' + adDomain);
	}

	async function create(e: SubmitEvent) {
		e.preventDefault();
		nError = '';
		const h = nHost.trim().toLowerCase().replace(/\.$/, '');
		if (!/^([a-z0-9-]+\.)+[a-z]{2,}$/.test(h)) {
			nError = `Nom d’hôte invalide (ex. portail.${mailDomain}).`;
			return;
		}
		if (st?.endpoints.some((x) => x.hostname === h)) {
			nError = 'Ce point d’entrée existe déjà.';
			return;
		}
		if (isInternal(h)) {
			nError = 'Let’s Encrypt ne peut pas valider un nom interne : la console présente déjà son certificat interne pour ces noms.';
			return;
		}
		nBusy = true;
		try {
			// The zone must exist at the DNS provider for the challenge.
			await api('POST', '/endpoints/settings/check', { hostname: h });
			await api('POST', '/endpoints', { hostname: h, service: nService });
			creating = false;
			toast(`${h} : certificat Let’s Encrypt demandé (validation DNS-01)`);
			await load();
		} catch (err) {
			nError = providerError(err);
		} finally {
			nBusy = false;
		}
	}
</script>

<svelte:head><title>Points d’entrée — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<div class="muted small">Infrastructure / Points d’entrée</div>
		<h1>Points d’entrée</h1>
		<p>Noms d’hôte exposés par LibreDS et leurs certificats TLS, émis et renouvelés automatiquement.</p>
	</div>
	{#if canWrite}
		<button
			type="button"
			class="btnp"
			onclick={openCreate}
			disabled={!configured}
			title={configured ? undefined : 'Renseignez d’abord le compte ACME et le fournisseur DNS'}>+ Point d’entrée</button
		>
	{/if}
</div>

{#if error}<div class="alert error" style="margin-bottom: 12px">{error}</div>{/if}

{#if st}
	<section class="card" style="overflow-x: auto">
		<table class="t" style="min-width: 760px">
			<thead>
				<tr>
					<th style="width: 26%">Nom d’hôte</th>
					<th style="width: 18%">Service</th>
					<th style="width: 18%">Certificat</th>
					<th style="width: 10%">Validation</th>
					<th style="width: 12%">Expire</th>
					<th style="width: 16%"></th>
				</tr>
			</thead>
			<tbody>
				{#each st.endpoints as e (e.id)}
					{@const d = daysLeft(e)}
					{@const [slabel, scls] = statusChip[e.status]}
					<tr>
						<th scope="row" class="mono host">
							{e.hostname}
							{#if e.status === 'failed' && e.last_error}<div class="err small">{e.last_error}</div>{/if}
						</th>
						<td>{services[e.service] ?? e.service}</td>
						<td>
							{#if e.not_after}
								{#if e.staging}<span class="chip warn" title="Certificat de test : non reconnu par les navigateurs">Let’s Encrypt (staging)</span>
								{:else}<span class="chip ok">Let’s Encrypt</span>{/if}
							{/if}
							{#if slabel}<span class="chip {scls}">{slabel}</span>{/if}
						</td>
						<td class="mono small">DNS-01</td>
						<td>
							{#if d !== null}<span class="chip {expiryClass(d)}" title={formatDate(e.not_after)}>{d} j</span>{:else}<span class="muted">—</span>{/if}
						</td>
						<td style="text-align: right; white-space: nowrap">
							{#if canWrite}
								<button type="button" class="btn sm" onclick={() => renew(e)} disabled={e.status === 'issuing'}>Renouveler</button>
								<button type="button" class="btn sm danger" aria-label="Supprimer le point d’entrée" onclick={() => remove(e)}>✕</button>
							{/if}
						</td>
					</tr>
				{:else}
					<tr><td colspan="6" class="muted">Aucun point d’entrée public : la console présente le certificat de sa CA interne.</td></tr>
				{/each}
			</tbody>
		</table>
	</section>

	{#if st.endpoints.length && st.controllers.length}
		<p class="muted small deploy">
			Installés sur :
			{#each st.controllers as c, i (c.id)}
				{#if i},{/if}
				<span class="mono">{c.hostname}</span>
				{#if c.status !== 'active'}<span class="muted">(non installé)</span>
				{:else if c.up_to_date}<span class="ok">✓</span>
				{:else}<span class="muted">(en cours…)</span>{/if}
			{/each}
			— chaque console les charge d’elle-même. Faites pointer chaque nom (A/AAAA) vers les serveurs qui doivent le servir.
		</p>
	{/if}

	<section class="card pad" style="margin-top: 16px">
		<div class="row" style="justify-content: space-between">
			<h2>Compte ACME (Let’s Encrypt) et fournisseur DNS</h2>
			{#if canWrite && !editing}<button type="button" class="btn sm" onclick={() => (editing = true)}>Modifier</button>{/if}
		</div>
		<form class="stack" style="margin-top: 14px" onsubmit={saveSettings}>
			<div class="grid2">
				<label class="field">E-mail du compte
					<input class="inp" type="email" bind:value={fEmail} placeholder={'pki@' + mailDomain} disabled={!editing} autocomplete="off" />
				</label>
				<label class="field">Environnement
					<select class="inp" bind:value={fStaging} disabled={!editing}>
						<option value="production">Production</option>
						<option value="staging">Staging (tests)</option>
					</select>
				</label>
				<label class="field">Fournisseur DNS
					<select class="inp" disabled><option>PowerDNS (API HTTP)</option></select>
				</label>
				<label class="field">URL de l’API
					<input class="inp mono" bind:value={fURL} placeholder={'https://dns.' + mailDomain + ':8081'} disabled={!editing} autocomplete="off" />
				</label>
				<label class="field">Identifiant du serveur
					<input class="inp mono" bind:value={fServer} placeholder="localhost" disabled={!editing} autocomplete="off" />
				</label>
				<label class="field">Clé d’API
					<input
						class="inp mono"
						type="password"
						bind:value={fKey}
						placeholder={st.settings.dns_api_key_set ? 'enregistrée — laisser vide pour la conserver' : 'X-API-Key de PowerDNS'}
						disabled={!editing}
						autocomplete="new-password"
					/>
				</label>
			</div>
			<p class="muted small">
				Renouvellement automatique 30 jours avant l’échéance (au dernier tiers de validité pour les certificats courts). La validation DNS-01 publie un enregistrement TXT
				<span class="mono">_acme-challenge.&lt;nom&gt;</span> par l’API, puis le retire : aucun port à ouvrir, et un même nom peut
				pointer vers plusieurs serveurs. La clé est chiffrée et n’est jamais réaffichée ; limitez-la si possible aux zones publiques concernées.
			</p>
			<p class="muted small">
				Let’s Encrypt exige un nom public ({mailDomain}) ; les noms internes ({adDomain}) gardent le certificat de la CA interne de chaque serveur.
			</p>
			{#if fError}<div class="alert error">{fError}</div>{/if}
			{#if fInfo}<div class="alert info">{fInfo}</div>{/if}
			{#if editing}
				<div class="row" style="justify-content: flex-end">
					<button type="button" class="btn" onclick={() => { editing = false; fError = fInfo = ''; fillForm(); }}>Annuler</button>
					<button type="submit" class="btnp" disabled={fBusy}>Enregistrer</button>
				</div>
			{:else if canWrite && configured}
				<div class="row" style="justify-content: flex-end">
					<button type="button" class="btn sm" onclick={checkDNS}>Tester la connexion</button>
				</div>
			{/if}
		</form>
	</section>
{/if}

{#if creating}
	<Modal title="Nouveau point d’entrée" onclose={() => (creating = false)}>
		<form class="stack" onsubmit={create}>
			<label class="field">Nom d’hôte<input class="inp mono" bind:value={nHost} placeholder={'portail.' + mailDomain} autocomplete="off" /></label>
			<label class="field">Service
				<select class="inp" bind:value={nService}>
					{#each Object.entries(services) as [k, label] (k)}<option value={k}>{label}</option>{/each}
				</select>
			</label>
			<label class="field">Certificat
				<select class="inp" disabled><option>Let’s Encrypt (public) — DNS-01 (enregistrement TXT)</option></select>
			</label>
			<div class="muted small">Le nom doit appartenir à une zone de votre fournisseur DNS. Le certificat est installé sur la console de chaque contrôleur.</div>
			{#if nError}<div class="alert error">{nError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (creating = false)}>Annuler</button>
				<button type="submit" class="btnp" disabled={nBusy}>Créer</button>
			</div>
		</form>
	</Modal>
{/if}

<style>
	.host { font-weight: 600; text-align: left; }
	.err { color: var(--danger); font-family: inherit; font-weight: 400; margin-top: 4px; word-break: break-word; }
	.grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 12px 16px; }
	.deploy { margin-top: 8px; }
	.ok { color: var(--ok); font-weight: 600; }
	.chip + .chip { margin-left: 4px; }
</style>
