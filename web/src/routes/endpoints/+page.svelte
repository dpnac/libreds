<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import { api, ApiError, type DNSProvider, type DNSRoute, type Endpoint, type EndpointsState } from '#lib/api.ts';
	import { auth, can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';
	import { dirErrorText } from '#lib/directory.ts';
	import { dnsKindTexts, formatDate } from '#lib/i18n.ts';
	import Modal from '#lib/components/Modal.svelte';

	let st = $state<EndpointsState | null>(null);
	let error = $state('');
	let timer: ReturnType<typeof setTimeout> | undefined;

	const canWrite = $derived(can('settings.write'));
	const mailDomain = $derived(auth.session?.organization?.mail_domain || 'entreprise.fr');
	const adDomain = $derived(auth.session?.organization?.ad_domain || 'entreprise.lan');
	const configured = $derived(!!st && !!st.settings.email && st.providers.length > 0);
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
		sso: 'SSO seulement',
		enroll: 'Enrôlement des appareils',
		api: 'API',
		custom: 'Personnalisé'
	};
	const ssoHint =
		'Ce nom ne sert que la connexion unique : pages de connexion, Mon espace, serveur OpenID Connect et API des comptes de service. La console d’administration y répond « introuvable ».';
	const issuers: Record<Endpoint['issuer'], string> = {
		acme: 'Let’s Encrypt (public) — DNS-01',
		internal: 'CA interne — reconnue par les ordinateurs inscrits',
		self: 'Auto-signé — tests uniquement'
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

	async function setService(e: Endpoint, service: Endpoint['service']) {
		if (service === e.service) return;
		try {
			await api('PATCH', `/endpoints/${e.id}`, { service });
			toast(`${e.hostname} : ${services[service]}`);
		} catch (err) {
			error = dirErrorText(err);
		}
		await load();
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

	// ------------------------------------------------------------ ACME account
	let editing = $state(false);
	let fEmail = $state('');
	let fStaging = $state('production');
	let fError = $state('');
	let fBusy = $state(false);

	function fillForm() {
		if (!st) return;
		fEmail = st.settings.email;
		fStaging = st.settings.staging ? 'staging' : 'production';
	}

	async function saveSettings(e: SubmitEvent) {
		e.preventDefault();
		fError = '';
		fBusy = true;
		try {
			await api('PUT', '/endpoints/settings', { email: fEmail, staging: fStaging === 'staging' });
			editing = false;
			toast('Compte ACME enregistré');
			await load();
		} catch (err) {
			fError = dirErrorText(err);
		} finally {
			fBusy = false;
		}
	}

	function providerError(err: unknown): string {
		if (err instanceof ApiError && err.code === 'no_zone') {
			// First line: the name; next ones: providers that could not be asked.
			const [first, ...others] = String(err.details?.error ?? '').split('\n');
			const name = first.split(': ')[0].replace(/^_acme-challenge\./, '');
			const head = `Aucune zone de vos fournisseurs DNS ne contient ${name || 'ce nom'}.`;
			return others.length ? `${head} Fournisseurs injoignables : ${others.join(' · ')}` : head;
		}
		if (err instanceof ApiError && err.code === 'dns_provider_error') {
			const detail = String(err.details?.error ?? '');
			return detail ? `L’API du fournisseur DNS a refusé la requête : ${detail}` : 'L’API du fournisseur DNS a refusé la requête.';
		}
		return dirErrorText(err);
	}

	// ------------------------------------------------------------ DNS providers
	const kindName = (id: string) => st?.kinds.find((k) => k.id === id)?.name ?? id;
	const fieldText = (kind: string, name: string) => dnsKindTexts[kind]?.fields[name] ?? { label: name };
	const placeholder = (t?: string) => (t ?? '').replaceAll('{domain}', mailDomain);

	let pOpen = $state(false);
	let pEdit = $state<DNSProvider | null>(null);
	let pName = $state('');
	let pKind = $state('powerdns');
	let pValues = $state<Record<string, string>>({});
	let pZones = $state('');
	let pError = $state('');
	let pBusy = $state(false);
	const pKindDef = $derived(st?.kinds.find((k) => k.id === pKind));
	let checks = $state<Record<string, { ok: boolean; text: string } | 'busy'>>({});

	function defaults(kind: string): Record<string, string> {
		const v: Record<string, string> = {};
		for (const f of st?.kinds.find((k) => k.id === kind)?.fields ?? []) if (f.default) v[f.name] = f.default;
		return v;
	}

	function openProvider(p: DNSProvider | null) {
		pEdit = p;
		pName = p?.name ?? '';
		pKind = p?.kind ?? st?.kinds[0]?.id ?? 'powerdns';
		pValues = { ...defaults(pKind), ...(p?.config ?? {}) };
		pZones = (p?.zones ?? []).map((z) => z.replace(/\.$/, '')).join('\n');
		pError = '';
		pOpen = true;
	}

	async function saveProvider(e: SubmitEvent) {
		e.preventDefault();
		if (!pKindDef) return;
		pError = '';
		pBusy = true;
		const config: Record<string, string> = {};
		const secrets: Record<string, string> = {};
		for (const f of pKindDef.fields) (f.secret ? secrets : config)[f.name] = pValues[f.name] ?? '';
		const body = {
			name: pName,
			kind: pKind,
			config,
			secrets,
			zones: pZones.split(/[\s,;]+/).filter(Boolean)
		};
		try {
			const saved = pEdit
				? await api<DNSProvider>('PUT', `/endpoints/dns-providers/${pEdit.id}`, body)
				: await api<DNSProvider>('POST', '/endpoints/dns-providers', body);
			pOpen = false;
			toast(`Fournisseur DNS ${saved.name} enregistré`);
			await load();
			await checkProvider(saved);
		} catch (err) {
			pError = dirErrorText(err);
		} finally {
			pBusy = false;
		}
	}

	async function checkProvider(p: DNSProvider) {
		checks[p.id] = 'busy';
		try {
			const r = await api<{ zones: string[] }>('POST', `/endpoints/dns-providers/${p.id}/check`);
			const zones = r.zones.map((z) => z.replace(/\.$/, ''));
			checks[p.id] = {
				ok: true,
				text: zones.length ? `L’API répond. Zones : ${zones.join(', ')}` : 'L’API répond, mais aucune zone n’est accessible avec ces identifiants.'
			};
		} catch (err) {
			checks[p.id] = { ok: false, text: providerError(err) };
		}
	}

	async function removeProvider(p: DNSProvider) {
		if (!window.confirm(`Supprimer le fournisseur DNS ${p.name} ? Les certificats déjà émis restent valides, mais leurs noms ne pourront plus être renouvelés sans autre fournisseur pour leur zone.`)) return;
		try {
			await api('DELETE', `/endpoints/dns-providers/${p.id}`);
			toast(`${p.name} supprimé`);
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}

	// ------------------------------------------------------------ creation
	let creating = $state(false);
	let nHost = $state('');
	let nService = $state<Endpoint['service']>('console');
	let nIssuer = $state<Endpoint['issuer']>('acme');
	let nError = $state('');
	let nBusy = $state(false);
	let nRoute = $state<DNSRoute | null>(null);

	function openCreate() {
		nHost = nError = '';
		nRoute = null;
		nService = 'console';
		nIssuer = configured ? 'acme' : st?.internal_ca ? 'internal' : 'self';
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
		if (nIssuer === 'acme' && isInternal(h)) {
			nError = 'Let’s Encrypt ne peut pas valider un nom interne : choisissez la CA interne ou un certificat auto-signé.';
			return;
		}
		nBusy = true;
		try {
			if (nIssuer === 'acme') {
				// A DNS provider must hold the zone of the challenge record.
				const route = await api<DNSRoute>('POST', '/endpoints/check', { hostname: h });
				nRoute = route;
				await api('POST', '/endpoints', { hostname: h, service: nService, issuer: nIssuer });
				toast(`${h} : certificat Let’s Encrypt demandé (défi DNS-01 chez ${route.provider})`);
			} else {
				await api('POST', '/endpoints', { hostname: h, service: nService, issuer: nIssuer });
				toast(`${h} : certificat ${nIssuer === 'internal' ? 'de la CA interne' : 'auto-signé'} en cours d’émission`);
			}
			creating = false;
			await load();
		} catch (err) {
			nRoute = null;
			nError = providerError(err);
		} finally {
			nBusy = false;
		}
	}

	async function previewRoute() {
		nRoute = null;
		const h = nHost.trim().toLowerCase().replace(/\.$/, '');
		if (nIssuer !== 'acme' || !/^([a-z0-9-]+\.)+[a-z]{2,}$/.test(h) || isInternal(h)) return;
		try {
			nRoute = await api<DNSRoute>('POST', '/endpoints/check', { hostname: h });
			nError = '';
		} catch (err) {
			nError = providerError(err);
		}
	}
	const bare = (n: string) => n.replace(/\.$/, '');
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
			>+ Point d’entrée</button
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
						<td>
							{#if canWrite}
								<select class="inp svc" aria-label="Service de {e.hostname}" value={e.service} onchange={(ev) => setService(e, ev.currentTarget.value as Endpoint['service'])}>
									{#each Object.entries(services) as [k, label] (k)}<option value={k}>{label}</option>{/each}
								</select>
							{:else}{services[e.service] ?? e.service}{/if}
						</td>
						<td>
							{#if e.issuer === 'internal'}<span class="chip accent" title="Reconnu par les ordinateurs inscrits">CA interne</span>
							{:else if e.issuer === 'self'}<span class="chip warn" title="Non reconnu par les navigateurs : pour les tests">Auto-signé</span>
							{:else if e.staging && e.not_after}<span class="chip warn" title="Certificat de test : non reconnu par les navigateurs">Let’s Encrypt (staging)</span>
							{:else}<span class="chip ok">Let’s Encrypt</span>{/if}
							{#if slabel}<span class="chip {scls}">{slabel}</span>{/if}
						</td>
						<td class="mono small">{e.issuer === 'acme' ? 'DNS-01' : '—'}</td>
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
					<tr><td colspan="6" class="muted">Aucun point d’entrée : la console présente le certificat de sa CA interne.</td></tr>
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
			<h2>Fournisseurs DNS</h2>
			{#if canWrite}<button type="button" class="btn sm" onclick={() => openProvider(null)}>+ Fournisseur</button>{/if}
		</div>
		<p class="muted small" style="margin-top: 6px">
			La validation DNS-01 publie un enregistrement TXT <span class="mono">_acme-challenge.&lt;nom&gt;</span> par l’API du fournisseur qui
			héberge la zone du nom, puis le retire : aucun port à ouvrir, et un même nom peut pointer vers plusieurs serveurs. Avec plusieurs
			fournisseurs, LibreDS choisit celui dont la zone correspond le mieux au nom.
		</p>
		<div style="overflow-x: auto; margin-top: 10px">
			<table class="t" style="min-width: 620px">
				<thead>
					<tr>
						<th style="width: 26%">Nom</th>
						<th style="width: 22%">Type</th>
						<th>Zones</th>
						<th style="width: 24%"></th>
					</tr>
				</thead>
				<tbody>
					{#each st.providers as p (p.id)}
						{@const c = checks[p.id]}
						<tr>
							<th scope="row" class="host">{p.name}</th>
							<td>{kindName(p.kind)}</td>
							<td class="small">
								{#if p.zones.length}<span class="mono">{p.zones.map(bare).join(', ')}</span>
								{:else}<span class="muted">celles que liste son API</span>{/if}
								{#if c && c !== 'busy'}<div class={c.ok ? 'okmsg' : 'err'}>{c.text}</div>{/if}
							</td>
							<td style="text-align: right; white-space: nowrap">
								{#if canWrite}
									<button type="button" class="btn sm" onclick={() => checkProvider(p)} disabled={c === 'busy'}>{c === 'busy' ? 'Test…' : 'Tester'}</button>
									<button type="button" class="btn sm" onclick={() => openProvider(p)}>Modifier</button>
									<button type="button" class="btn sm danger" aria-label="Supprimer le fournisseur DNS" onclick={() => removeProvider(p)}>✕</button>
								{/if}
							</td>
						</tr>
					{:else}
						<tr><td colspan="4" class="muted">Aucun fournisseur DNS : ajoutez celui qui héberge vos zones publiques.</td></tr>
					{/each}
				</tbody>
			</table>
		</div>
		<p class="muted small" style="margin-top: 10px">
			Zone hébergée ailleurs, sans API ? Déléguez le défi par un alias : <span class="mono">_acme-challenge.portail.{mailDomain}. CNAME
			portail.&lt;zone gérée par API&gt;.</span> — LibreDS suit l’alias et publie le TXT dans la zone cible, chez le fournisseur
			qui la gère.
		</p>
	</section>

	<section class="card pad" style="margin-top: 16px">
		<div class="row" style="justify-content: space-between">
			<h2>Compte ACME (Let’s Encrypt)</h2>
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
			</div>
			<p class="muted small">
				Renouvellement automatique 30 jours avant l’échéance (au dernier tiers de validité pour les certificats courts).
				Let’s Encrypt exige un nom public ({mailDomain}) ; les noms internes ({adDomain}) gardent le certificat de la CA interne de chaque serveur.
			</p>
			{#if fError}<div class="alert error">{fError}</div>{/if}
			{#if editing}
				<div class="row" style="justify-content: flex-end">
					<button type="button" class="btn" onclick={() => { editing = false; fError = ''; fillForm(); }}>Annuler</button>
					<button type="submit" class="btnp" disabled={fBusy}>Enregistrer</button>
				</div>
			{/if}
		</form>
	</section>
{/if}

{#if creating}
	<Modal title="Nouveau point d’entrée" onclose={() => (creating = false)}>
		<form class="stack" onsubmit={create}>
			<label class="field">Nom d’hôte<input class="inp mono" bind:value={nHost} onchange={previewRoute} placeholder={'portail.' + mailDomain} autocomplete="off" /></label>
			<label class="field">Service
				<select class="inp" bind:value={nService}>
					{#each Object.entries(services) as [k, label] (k)}<option value={k}>{label}</option>{/each}
				</select>
			</label>
			{#if nService === 'sso'}
				<div class="muted small">{ssoHint}</div>
			{/if}
			<label class="field">Certificat
				<select class="inp" bind:value={nIssuer} onchange={previewRoute}>
					{#each Object.entries(issuers) as [k, label] (k)}
						<option value={k} disabled={(k === 'acme' && !configured) || (k === 'internal' && !st?.internal_ca)}>{label}</option>
					{/each}
				</select>
			</label>
			{#if nIssuer === 'internal'}
				<div class="muted small">Pour les noms internes (<span class="mono">intranet.{adDomain}</span>) : signé par l’autorité interne que les ordinateurs inscrits reconnaissent, valable 397 jours et renouvelé automatiquement. Le nom doit pointer vers un contrôleur (enregistrement DNS).</div>
			{:else if nIssuer === 'self'}
				<div class="alert warn small">Un certificat auto-signé n’est reconnu par aucun navigateur : réservez-le aux essais.</div>
			{:else if nRoute}
				<div class="alert info small">
					Défi publié chez <strong>{nRoute.provider}</strong>, zone <span class="mono">{bare(nRoute.zone)}</span
					>{#if nRoute.target !== nRoute.challenge}, délégué par alias vers <span class="mono">{bare(nRoute.target)}</span>{/if}.
				</div>
			{:else}
				<div class="muted small">Le nom doit appartenir à une zone de l’un de vos fournisseurs DNS (ou y être délégué par alias). Le certificat est installé sur la console de chaque contrôleur.</div>
			{/if}
			{#if nError}<div class="alert error">{nError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (creating = false)}>Annuler</button>
				<button type="submit" class="btnp" disabled={nBusy}>Créer</button>
			</div>
		</form>
	</Modal>
{/if}

{#if pOpen && st}
	<Modal title={pEdit ? `Fournisseur DNS ${pEdit.name}` : 'Nouveau fournisseur DNS'} onclose={() => (pOpen = false)}>
		<form class="stack" onsubmit={saveProvider}>
			<label class="field">Nom<input class="inp" bind:value={pName} placeholder="DNS public" maxlength="64" autocomplete="off" /></label>
			<label class="field">Type
				<select class="inp" bind:value={pKind} disabled={!!pEdit} onchange={() => (pValues = defaults(pKind))}>
					{#each st.kinds as k (k.id)}<option value={k.id}>{k.name}</option>{/each}
				</select>
			</label>
			{#if dnsKindTexts[pKind]}<p class="muted small">{dnsKindTexts[pKind].help}</p>{/if}
			{#if pKindDef}
				{#each pKindDef.fields as f (pKind + f.name)}
					{@const t = fieldText(pKind, f.name)}
					{@const stored = !!pEdit?.secrets_set.includes(f.name)}
					<label class="field"><span>{t.label}{#if f.optional}{' '}<span class="muted small">(facultatif)</span>{/if}</span>
						{#if f.options}
							<select class="inp mono" bind:value={pValues[f.name]}>
								{#each f.options as o (o)}<option value={o}>{o}</option>{/each}
							</select>
						{:else if f.secret}
							<input
								class="inp mono"
								type="password"
								bind:value={pValues[f.name]}
								placeholder={stored ? 'enregistré — laisser vide pour le conserver' : placeholder(t.placeholder)}
								autocomplete="new-password"
							/>
						{:else}
							<input class="inp mono" bind:value={pValues[f.name]} placeholder={placeholder(t.placeholder) || f.default || ''} autocomplete="off" />
						{/if}
						{#if t.help}<span class="muted small">{t.help}</span>{/if}
					</label>
				{/each}
				<label class="field"><span>Zones{#if !pKindDef.zones_required}{' '}<span class="muted small">(facultatif)</span>{/if}</span>
					<textarea class="inp mono" rows="3" bind:value={pZones} placeholder={mailDomain}></textarea>
					<span class="muted small">
						{dnsKindTexts[pKind]?.zonesHelp ?? 'Vide : toutes les zones que liste l’API. Sinon, une zone par ligne pour limiter ce fournisseur.'}
					</span>
				</label>
			{/if}
			<p class="muted small">Les secrets sont chiffrés et ne sont jamais réaffichés ; limitez-les si possible aux zones concernées.</p>
			{#if pError}<div class="alert error">{pError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (pOpen = false)}>Annuler</button>
				<button type="submit" class="btnp" disabled={pBusy}>Enregistrer</button>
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
	.okmsg { color: var(--ok); margin-top: 4px; word-break: break-word; }
	.chip + .chip { margin-left: 4px; }
	.svc { padding: 4px 6px; font-size: 13px; width: auto; max-width: 100%; }
</style>
