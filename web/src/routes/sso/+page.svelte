<script lang="ts">
	// Single sign-on: settings, OIDC applications and service accounts
	// (OAuth 2.0 client credentials) served by Ory Hydra, SAML applications
	// served by LibreDS itself.
	import {
		api,
		type ClientKind,
		type DirGroup,
		type DirOU,
		type GroupsClaim,
		type SAMLConfig,
		type SAMLIdentityProvider,
		type SSOClient,
		type TokenAuth,
		type SSOSettings,
		type SSOTokenPreview
	} from '#lib/api.ts';
	import { parseSPMetadata } from './saml.ts';
	import { clientKindLabel, clientKinds, formatDate, relative, scopeLabels } from '#lib/i18n.ts';
	import { baseDN, dirErrorText, ouPath } from '#lib/directory.ts';
	import { can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';
	import Modal from '#lib/components/Modal.svelte';
	import KerberosSSO from '#lib/components/KerberosSSO.svelte';

	let settings = $state<SSOSettings | null>(null);
	let clients = $state<SSOClient[]>([]);
	let groups = $state<DirGroup[]>([]);
	let ous = $state<DirOU[]>([]);
	let error = $state('');
	let loaded = $state(false);
	const write = $derived(can('sso.write'));

	$effect(() => {
		load();
	});

	async function load() {
		error = '';
		try {
			settings = await api<SSOSettings>('GET', '/sso/settings');
			resetSettingsForm();
			clients = (await api<{ clients: SSOClient[] | null }>('GET', '/sso/clients')).clients ?? [];
			if (settings.enabled) samlIdP = await api<SAMLIdentityProvider>('GET', '/sso/saml').catch(() => null);
			if (can('users.read')) {
				groups = (await api<{ groups: DirGroup[] | null }>('GET', '/groups').catch(() => ({ groups: [] }))).groups ?? [];
				ous = (await api<{ ous: DirOU[] | null }>('GET', '/ous').catch(() => ({ ous: [] }))).ous ?? [];
			}
		} catch (e) {
			error = dirErrorText(e);
		} finally {
			loaded = true;
		}
	}

	const issuer = $derived(settings?.issuer ?? '');
	let samlIdP = $state<SAMLIdentityProvider | null>(null);
	function downloadCertificate() {
		if (!samlIdP) return;
		const a = document.createElement('a');
		a.href = URL.createObjectURL(new Blob([samlIdP.certificate], { type: 'application/x-pem-file' }));
		a.download = 'libreds-saml.crt';
		a.click();
		URL.revokeObjectURL(a.href);
	}
	const apps = $derived(clients.filter((c) => c.kind !== 'service'));
	const services = $derived(clients.filter((c) => c.kind === 'service'));
	const ouName = (id: string) => {
		const o = ous.find((x) => x.id.toLowerCase() === id.toLowerCase());
		return o ? ouPath(o.dn, baseDN(o.dn)) : 'OU supprimée';
	};
	const groupName = (id: string) => groups.find((g) => g.id.toLowerCase() === id.toLowerCase())?.name ?? id;

	// ------------------------------------------------------------ settings
	let sEnabled = $state(false);
	let sIssuer = $state('');
	let sMFA = $state(true);
	let sPasskeys = $state(true);
	let sHours = $state(8);
	let sServiceOUs = $state<string[]>([]);
	let sError = $state('');
	let sBusy = $state(false);
	function resetSettingsForm() {
		if (!settings) return;
		sEnabled = settings.enabled;
		sIssuer = settings.issuer || (typeof window !== 'undefined' ? window.location.origin : '');
		sMFA = settings.require_mfa;
		sPasskeys = settings.passkeys ?? true;
		sHours = settings.session_hours;
		sServiceOUs = [...(settings.service_ous ?? [])];
	}
	const settingsDirty = $derived(
		!!settings &&
			(sEnabled !== settings.enabled || sIssuer.trim() !== settings.issuer || sMFA !== settings.require_mfa ||
				sPasskeys !== (settings.passkeys ?? true) ||
				sHours !== settings.session_hours ||
				sServiceOUs.join(',') !== (settings.service_ous ?? []).join(','))
	);
	async function saveSettings(e: SubmitEvent) {
		e.preventDefault();
		sError = '';
		sBusy = true;
		try {
			settings = await api<SSOSettings>('PUT', '/sso/settings', {
				enabled: sEnabled,
				issuer: sIssuer.trim(),
				require_mfa: sMFA,
				passkeys: sPasskeys,
				session_hours: Number(sHours),
				service_ous: sServiceOUs
			});
			resetSettingsForm();
			toast('Réglages du SSO enregistrés');
		} catch (err) {
			sError = dirErrorText(err);
		} finally {
			sBusy = false;
		}
	}
	const hydraState = $derived.by((): [string, string] => {
		if (!settings) return ['', ''];
		if (!settings.installed) return ['Hydra non installé', 'bad'];
		if (!settings.enabled) return ['Désactivé', ''];
		if (!settings.running) return ['Hydra ne répond pas', 'warn'];
		return ['En service', 'ok'];
	});

	// ------------------------------------------------------------ detail
	let selectedId = $state<string | null>(null);
	const selected = $derived(clients.find((c) => c.id === selectedId) ?? null);
	let dName = $state('');
	let dEnabled = $state(true);
	let dRedirects = $state<string[]>([]);
	let dPostLogout = $state<string[]>([]);
	let dHome = $state('');
	let dBackchannel = $state('');
	let dGroups = $state<string[]>([]);
	let dGroupsClaim = $state<GroupsClaim>('requested');
	let dScopes = $state<string[]>([]);
	let dTokenAuth = $state<TokenAuth>('client_secret_basic');
	let dClientCreds = $state(false);
	let dSAML = $state<SAMLConfig>(defaultSAML());
	let newRedirect = $state('');
	let newPostLogout = $state('');
	let dError = $state('');
	function select(c: SSOClient) {
		selectedId = c.id;
		dName = c.name;
		dEnabled = c.enabled;
		dRedirects = [...c.redirect_uris];
		dPostLogout = [...c.post_logout_uris];
		dHome = c.home_url;
		dBackchannel = c.backchannel_logout_uri;
		dGroups = [...c.allowed_groups];
		dGroupsClaim = c.groups_claim ?? 'requested';
		dScopes = [...c.scopes];
		dTokenAuth = c.token_auth ?? 'client_secret_basic';
		dClientCreds = c.client_credentials ?? false;
		dSAML = { ...defaultSAML(), ...(c.saml ?? {}) };
		pUser = '';
		pScopes = ['profile', 'email'];
		preview = null;
		pError = '';
		newRedirect = newPostLogout = '';
		dError = '';
	}
	// Token preview: the ID token claims an application would receive.
	const previewScopes = ['profile', 'email', 'groups', 'offline_access'];
	let pUser = $state('');
	let pScopes = $state<string[]>(['profile', 'email']);
	let preview = $state<SSOTokenPreview | null>(null);
	let pError = $state('');
	let pBusy = $state(false);
	async function runPreview() {
		const c = selected;
		if (!c || !pUser.trim()) return;
		pError = '';
		pBusy = true;
		try {
			const q = new URLSearchParams({ user: pUser.trim(), scope: ['openid', ...pScopes].join(' ') });
			preview = await api<SSOTokenPreview>('GET', `/sso/clients/${c.id}/token-preview?${q}`);
		} catch (err) {
			preview = null;
			pError = dirErrorText(err);
		} finally {
			pBusy = false;
		}
	}
	const groupsClaimLabels: Record<GroupsClaim, string> = {
		requested: 'Si l’application demande la portée « groups » (tous les groupes)',
		always: 'Toujours (tous les groupes)',
		allowed: 'Toujours (seulement les groupes autorisés)'
	};
	const samlGroupsLabels: Record<GroupsClaim, string> = {
		requested: 'Jamais',
		always: 'Toujours (tous les groupes)',
		allowed: 'Seulement les groupes autorisés'
	};
	function defaultSAML(): SAMLConfig {
		return { entity_id: '', slo_url: '', slo_binding: 'redirect', certificate: '', name_id: 'email', attributes: 'basic', signing: 'both', encrypt: false, signed_requests: false };
	}
	// What the API takes (the certificate's subject and expiry are its own).
	function samlInput(v: SAMLConfig) {
		return {
			entity_id: v.entity_id.trim(),
			slo_url: v.slo_url.trim(),
			slo_binding: v.slo_binding,
			certificate: v.certificate.trim(),
			name_id: v.name_id,
			attributes: v.attributes,
			signing: v.signing,
			encrypt: v.encrypt,
			signed_requests: v.signed_requests
		};
	}
	const nameIDLabels: Record<SAMLConfig['name_id'], string> = {
		email: 'Adresse e-mail',
		persistent: 'Identifiant permanent (GUID du compte)',
		login: 'Identifiant de connexion',
		upn: 'UPN (nom@domaine)'
	};
	const attributesLabels: Record<SAMLConfig['attributes'], string> = {
		basic: 'Noms courts (uid, mail, givenName, sn, displayName, groups)',
		oid: 'OID (urn:oid:…, avec nom lisible)',
		claims: 'Revendications Microsoft (http://schemas.xmlsoap.org/…)'
	};
	const signingLabels: Record<SAMLConfig['signing'], string> = {
		both: 'Réponse et assertion',
		assertion: 'Assertion seulement',
		response: 'Réponse seulement'
	};

	function addTo(list: string[], value: string): string[] {
		const v = value.trim();
		return v && !list.includes(v) ? [...list, v] : list;
	}
	async function saveDetail(e: SubmitEvent) {
		e.preventDefault();
		const c = selected!;
		dError = '';
		const body: Record<string, unknown> = { name: dName.trim() };
		if (c.kind !== 'spa' && c.kind !== 'saml') body.token_auth = dTokenAuth;
		if (c.kind === 'service') {
			body.scopes = dScopes;
		} else if (c.kind === 'saml') {
			body.enabled = dEnabled;
			body.redirect_uris = addTo(dRedirects, newRedirect);
			body.home_url = dHome.trim();
			body.allowed_groups = dGroups;
			body.groups_claim = dGroupsClaim;
			body.saml = samlInput(dSAML);
		} else {
			body.enabled = dEnabled;
			body.redirect_uris = addTo(dRedirects, newRedirect);
			body.post_logout_uris = addTo(dPostLogout, newPostLogout);
			body.home_url = dHome.trim();
			body.backchannel_logout_uri = dBackchannel.trim();
			body.allowed_groups = dGroups;
			body.groups_claim = dGroupsClaim;
			if (c.kind === 'web') body.client_credentials = dClientCreds;
		}
		try {
			const u = await api<SSOClient>('PATCH', `/sso/clients/${c.id}`, body);
			clients = clients.map((x) => (x.id === u.id ? u : x));
			select(u);
			toast(`« ${u.name} » enregistré`);
		} catch (err) {
			dError = dirErrorText(err);
		}
	}
	async function remove(c: SSOClient) {
		const what = c.kind === 'service' ? 'le compte de service' : 'l’application';
		if (!window.confirm(`Supprimer ${what} « ${c.name} » ? Ses jetons sont révoqués immédiatement.`)) return;
		try {
			await api('DELETE', `/sso/clients/${c.id}`);
			if (selectedId === c.id) selectedId = null;
			clients = clients.filter((x) => x.id !== c.id);
			toast(`« ${c.name} » supprimé`);
		} catch (err) {
			error = dirErrorText(err);
		}
	}
	async function rotate(c: SSOClient) {
		if (!window.confirm(`Régénérer le secret de « ${c.name} » ? L’ancien secret cesse de fonctionner immédiatement.`)) return;
		try {
			const r = await api<{ secret: string }>('POST', `/sso/clients/${c.id}/secret`);
			shown = { client: c, secret: r.secret, created: false };
			copied = '';
			await load();
		} catch (err) {
			dError = dirErrorText(err);
		}
	}

	// ------------------------------------------------------------ creation
	let creating = $state<ClientKind | null>(null);
	let nName = $state('');
	let nKind = $state<ClientKind>('web');
	let nRedirects = $state('');
	let nPostLogout = $state('');
	let nHome = $state('');
	let nScopes = $state<string[]>([]);
	let nSAML = $state<SAMLConfig>(defaultSAML());
	let nMetadata = $state('');
	let nMetaInfo = $state('');
	let nError = $state('');
	function openCreate(kind: ClientKind) {
		creating = kind;
		nKind = kind;
		nName = nRedirects = nPostLogout = nHome = nMetadata = nMetaInfo = '';
		nScopes = [];
		nSAML = defaultSAML();
		nError = '';
	}
	// SAML: the application's metadata fills the form (read here, never
	// sent as is).
	function importMetadata(xml: string) {
		nError = nMetaInfo = '';
		const m = parseSPMetadata(xml);
		if (typeof m === 'string') {
			nError = m;
			return;
		}
		nSAML = { ...nSAML, entity_id: m.entityID, slo_url: m.slo?.url ?? '', slo_binding: m.slo?.binding ?? 'redirect', certificate: m.certificate ?? '', signed_requests: m.signedRequests };
		nRedirects = m.acs.join('\n');
		nMetaInfo = `Métadonnées lues : ${m.acs.length} adresse${m.acs.length > 1 ? 's' : ''} de retour${m.slo ? ', déconnexion unique' : ''}${m.certificate ? ', certificat' : ''}.`;
	}
	async function metadataFile(e: Event & { currentTarget: HTMLInputElement }) {
		const f = e.currentTarget.files?.[0];
		if (!f) return;
		nMetadata = await f.text();
		importMetadata(nMetadata);
	}
	const lines = (s: string) => s.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
	async function create(e: SubmitEvent) {
		e.preventDefault();
		nError = '';
		const body: Record<string, unknown> = { name: nName.trim(), kind: nKind };
		if (nKind === 'service') body.scopes = nScopes;
		else if (nKind === 'saml') {
			body.redirect_uris = lines(nRedirects);
			body.home_url = nHome.trim();
			body.saml = samlInput(nSAML);
		} else {
			body.redirect_uris = lines(nRedirects);
			body.post_logout_uris = lines(nPostLogout);
			body.home_url = nHome.trim();
		}
		try {
			const r = await api<{ client: SSOClient; secret: string }>('POST', '/sso/clients', body);
			creating = null;
			clients = [...clients, r.client];
			if (r.secret) {
				shown = { client: r.client, secret: r.secret, created: true };
				copied = '';
			} else toast(`« ${r.client.name} » créé`);
			if (r.client.kind !== 'service') select(r.client);
		} catch (err) {
			nError = dirErrorText(err);
		}
	}
	const nValid = $derived(
		nName.trim() !== '' && (nKind === 'service' ? nScopes.length > 0 : lines(nRedirects).length > 0 && (nKind !== 'saml' || nSAML.entity_id.trim() !== ''))
	);

	// ------------------------------------------------------------ one-time secret
	let shown = $state<{ client: SSOClient; secret: string; created: boolean } | null>(null);
	let copied = $state('');
	async function copy(key: string, text: string) {
		await navigator.clipboard.writeText(text);
		copied = key;
	}

	function secretText(c: SSOClient): string {
		if (c.kind === 'spa') return 'Aucun (PKCE)';
		if (c.kind === 'saml') return 'Aucun (certificat)';
		if (c.secret_lost) return 'À régénérer';
		return c.secret_hint ? `…${c.secret_hint}` : '—';
	}
	function accessText(c: SSOClient): string {
		if (!c.allowed_groups.length) return 'Tous les utilisateurs';
		return c.allowed_groups.map(groupName).join(', ');
	}
	const scopeKeys = Object.keys(scopeLabels);
	const endpoints = $derived([
		['Découverte OpenID', '/.well-known/openid-configuration'],
		['Autorisation', '/oauth2/auth'],
		['Jeton', '/oauth2/token'],
		['Informations utilisateur', '/userinfo'],
		['Clés publiques (JWKS)', '/.well-known/jwks.json'],
		['Déconnexion', '/oauth2/sessions/logout']
	]);
</script>

<svelte:head><title>Applications SSO — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<h1>Applications SSO</h1>
		<p>Applications OpenID Connect (Ory Hydra) et SAML 2.0{issuer ? ` · émetteur ${issuer}` : ''}</p>
	</div>
	{#if write && settings?.enabled}
		<div class="row"><button type="button" class="btnp" onclick={() => openCreate('web')}>+ Nouvelle application</button></div>
	{/if}
</div>

{#if error}<div class="alert error">{error}</div>{/if}

{#if settings}
	<form class="card pad stack" onsubmit={saveSettings} aria-label="Réglages du SSO">
		<div class="row" style="justify-content: space-between">
			<h2>Authentification unique</h2>
			<span class="chip {hydraState[1]}">{hydraState[0]}</span>
		</div>
		{#if !settings.installed}
			<div class="alert warn">
				Le serveur OIDC n’est pas installé. Sur ce serveur : <code>sudo apt install libreds-hydra</code>, puis rechargez cette page.
			</div>
		{/if}
		<div class="row" style="gap: 20px; align-items: flex-end">
			<label class="row"><input type="checkbox" bind:checked={sEnabled} disabled={!write} /> Activer le SSO</label>
			<label class="row"><input type="checkbox" bind:checked={sMFA} disabled={!write} /> Double authentification obligatoire</label>
			<label class="row" title="Connexion sans mot de passe et double authentification par passkey (empreinte, visage, code PIN de l’appareil). Elles ne fonctionnent qu’à l’adresse de l’émetteur."
				><input type="checkbox" bind:checked={sPasskeys} disabled={!write} /> Passkeys</label
			>
		</div>
		<div class="row" style="gap: 16px; align-items: flex-start">
			<label class="field" style="flex: 2 1 320px"
				>Adresse de l’émetteur
				<input class="inp mono" bind:value={sIssuer} placeholder="https://sso.entreprise.fr" disabled={!write} />
				<span class="muted small"
					>Adresse publique HTTPS de cette console, que les applications utilisent (un point d’entrée Let’s Encrypt est recommandé). Déclarez ce nom
					avec le service « SSO seulement » dans <a href="/endpoints">Points d’entrée</a> : la console d’administration n’y répondra pas.</span
				>
			</label>
			<label class="field" style="flex: 1 1 140px"
				>Durée de session (heures)
				<input class="inp" type="number" min="1" max="720" bind:value={sHours} disabled={!write} />
			</label>
		</div>
		<div class="field">
			OU des comptes de service
			<div class="row" style="flex-wrap: wrap; gap: 6px">
				{#each sServiceOUs as o (o)}
					<span class="chip">{ouName(o)}{#if write}<button type="button" class="x" aria-label="Retirer {ouName(o)}" onclick={() => (sServiceOUs = sServiceOUs.filter((x) => x !== o))}>✕</button>{/if}</span>
				{:else}
					<span class="muted small">Aucune</span>
				{/each}
				{#if write && ous.length}
					<select class="inp" style="width: auto" aria-label="Ajouter une OU de comptes de service" onchange={(e) => { const v = e.currentTarget.value; if (v && !sServiceOUs.includes(v)) sServiceOUs = [...sServiceOUs, v]; e.currentTarget.value = ''; }}>
						<option value="">Ajouter une OU…</option>
						{#each ous.filter((o) => !o.container && !o.builtin && !sServiceOUs.includes(o.id)) as o (o.id)}<option value={o.id}>{ouPath(o.dn, baseDN(o.dn))}</option>{/each}
					</select>
				{/if}
			</div>
			<span class="muted small"
				>Comptes techniques (sauvegarde, liaison LDAP, imprimantes…) : les comptes de ces OU, sous-OU comprises, ne se connectent jamais au SSO et ne
				sont donc jamais invités à configurer la double authentification. Ils gardent l’annuaire (LDAP, Kerberos) et les mots de passe
				d’application. Leurs sessions SSO sont fermées à l’ajout de l’OU ou à leur déplacement dans l’OU.</span
			>
		</div>
		{#if sError}<div class="alert error">{sError}</div>{/if}
		{#if write}
			<div class="row">
				<button type="submit" class="btnp" disabled={!settingsDirty || sBusy}>Enregistrer</button>
				{#if settingsDirty}<button type="button" class="btn" onclick={resetSettingsForm}>Annuler</button>{/if}
			</div>
		{/if}
		{#if settings.enabled && issuer}
			<details>
				<summary class="small">Points de terminaison OpenID Connect</summary>
				<dl class="kv small" style="margin-top: 8px">
					{#each endpoints as [label, path] (path)}<dt>{label}</dt><dd class="mono">{issuer}{path}</dd>{/each}
				</dl>
				<p class="muted small" style="margin: 8px 0 0">
					Les utilisateurs gèrent leur compte sur <a href="/compte" target="_blank" rel="noopener">{issuer}/compte</a>.
				</p>
			</details>
		{/if}
		{#if settings.enabled && samlIdP}
			<details>
				<summary class="small">Fournisseur d’identité SAML</summary>
				<dl class="kv small" style="margin-top: 8px">
					<dt>Métadonnées</dt>
					<dd class="row" style="gap: 6px"><span class="mono">{samlIdP.metadata_url}</span><button type="button" class="lnk small" onclick={() => copy('md', samlIdP!.metadata_url)}>{copied === 'md' ? 'Copié' : 'Copier'}</button></dd>
					<dt>Entity ID</dt><dd class="mono">{samlIdP.entity_id}</dd>
					<dt>Connexion (SSO)</dt><dd class="mono">{samlIdP.sso_url}</dd>
					<dt>Déconnexion (SLO)</dt><dd class="mono">{samlIdP.slo_url}</dd>
					<dt>Certificat</dt>
					<dd>
						<span class="mono">SHA-256 {samlIdP.sha256}</span><br />
						<span class="muted">valable jusqu’au {formatDate(samlIdP.expires)}</span>
						<button type="button" class="lnk small" onclick={downloadCertificate}>Télécharger</button>
					</dd>
				</dl>
				<p class="muted small" style="margin: 8px 0 0">
					Donnez l’adresse des métadonnées à l’application ; à défaut, l’Entity ID, l’adresse de connexion et le certificat. Liaisons
					HTTP-Redirect et HTTP-POST, signatures RSA-SHA256.
				</p>
			</details>
		{/if}
	</form>
{/if}

{#if loaded && settings?.enabled}
	<KerberosSSO {write} />
	<div class="row" style="gap: 24px; align-items: flex-start; margin-top: 20px">
		<section class="card" style="flex: 3 1 520px; min-width: 0; overflow-x: auto" aria-label="Applications">
			<table class="t">
				<thead><tr><th>Application</th><th>Protocole</th><th class="hide-m">Accès</th><th>État</th></tr></thead>
				<tbody>
					{#each apps as c (c.id)}
						<tr class="clickable" class:sel={selectedId === c.id} onclick={() => select(c)}>
							<td><b>{c.name}</b><div class="muted small mono">{c.id}</div></td>
							<td class="small">{c.kind === 'saml' ? 'SAML 2.0' : `OIDC · ${clientKindLabel(c.kind)}`}</td>
							<td class="hide-m small">{accessText(c)}</td>
							<td>
								{#if c.sync_error}<span class="chip bad" title={c.sync_error}>Erreur Hydra</span>
								{:else if c.enabled}<span class="chip ok">Active</span>
								{:else}<span class="chip">Désactivée</span>{/if}
							</td>
						</tr>
					{:else}
						<tr><td colspan="4" class="muted">Aucune application. Ajoutez-en une pour que vos utilisateurs s’y connectent avec leur compte de l’annuaire.</td></tr>
					{/each}
				</tbody>
			</table>
		</section>

		{#if selected}
			{@const c = selected}
			<form class="card pad stack detail" onsubmit={saveDetail} aria-label="Détail de l’application">
				<div class="row" style="justify-content: space-between; flex-wrap: nowrap">
					<h2>{c.name}</h2>
					<button type="button" class="lnk" onclick={() => (selectedId = null)}>Fermer</button>
				</div>
				<dl class="kv small">
					<dt>Type</dt><dd>{clientKindLabel(c.kind)}</dd>
					<dt>{c.kind === 'saml' ? 'Identifiant' : 'Client ID'}</dt>
					<dd class="row" style="gap: 6px"><code class="mono">{c.id}</code><button type="button" class="lnk small" onclick={() => copy('id', c.id)}>{copied === 'id' ? 'Copié' : 'Copier'}</button></dd>
					{#if c.kind === 'saml'}
						<dt>Certificat</dt>
						<dd>{c.saml?.certificate_subject ? `${c.saml.certificate_subject} · jusqu’au ${formatDate(c.saml.certificate_expires ?? '')}` : 'Aucun'}</dd>
					{:else}
						<dt>Secret</dt>
						<dd class="row" style="gap: 6px">
							<span class="mono">{secretText(c)}</span>
							{#if write && c.kind !== 'spa'}<button type="button" class="lnk small" onclick={() => rotate(c)}>Régénérer</button>{/if}
						</dd>
					{/if}
					<dt>Dernier usage</dt><dd>{relative(c.last_used_at)}</dd>
					<dt>Créée le</dt><dd>{formatDate(c.created_at)}{c.created_by ? ` par ${c.created_by}` : ''}</dd>
				</dl>
				{#if c.sync_error}<div class="alert error small">Hydra : {c.sync_error}</div>{/if}
				<label class="field">Nom<input class="inp" bind:value={dName} maxlength="64" disabled={!write} required /></label>
				{#if c.kind !== 'service'}
					<label class="row"><input type="checkbox" bind:checked={dEnabled} disabled={!write} /> Application active</label>
				{/if}

				{#if c.kind === 'service'}
					{@render scopePicker(dScopes, (v) => (dScopes = v), !write)}
				{:else if c.kind === 'saml'}
					{@render samlFields(dSAML, !write)}
					{@render uriList('Adresses de retour (ACS)', 'Assertion Consumer Service en HTTP-POST ; la première sert aussi aux connexions lancées depuis Mon espace.', dRedirects, (v) => (dRedirects = v), newRedirect, (v) => (newRedirect = v))}
					<label class="field"
						>Adresse d’accueil <input class="inp mono" bind:value={dHome} placeholder="facultatif" disabled={!write} />
						<span class="muted small">Lien « Ouvrir » de Mon espace. Vide : la connexion part de LibreDS vers l’application (IdP-initiated).</span></label
					>
					{@render groupPicker()}
					<label class="field"
						>Groupes envoyés (attribut « groups »)
						<select class="inp" bind:value={dGroupsClaim} disabled={!write}>
							{#each Object.entries(samlGroupsLabels) as [v, label] (v)}<option value={v} disabled={v === 'allowed' && !dGroups.length}>{label}</option>{/each}
						</select></label
					>
				{:else}
					{@render uriList('URLs de redirection', 'Adresses où Hydra renvoie après la connexion (exactes, HTTPS sauf localhost).', dRedirects, (v) => (dRedirects = v), newRedirect, (v) => (newRedirect = v))}
					{@render uriList('URLs après déconnexion', 'Adresses autorisées en post_logout_redirect_uri.', dPostLogout, (v) => (dPostLogout = v), newPostLogout, (v) => (newPostLogout = v))}
					<label class="field"
						>Adresse d’accueil <input class="inp mono" bind:value={dHome} placeholder="https://app.entreprise.fr" disabled={!write} />
						<span class="muted small">Lien « Ouvrir » de Mon espace.</span></label
					>
					<label class="field"
						>Déconnexion back-channel <input class="inp mono" bind:value={dBackchannel} placeholder="facultatif" disabled={!write} /></label
					>
					{@render groupPicker()}
					<label class="field"
						>Groupes envoyés (revendication « groups »)
						<select class="inp" bind:value={dGroupsClaim} disabled={!write}>
							{#each Object.entries(groupsClaimLabels) as [v, label] (v)}<option value={v} disabled={v === 'allowed' && !dGroups.length}>{label}</option>{/each}
						</select>
						<span class="muted small"
							>« Toujours » pour les applications qui ne demandent que openid, profile et email (NetBird par exemple). Les groupes autorisés
							seulement : l’application ne voit pas les autres groupes de l’annuaire.</span
						></label
					>
				{/if}
				{#if c.kind !== 'spa' && c.kind !== 'saml'}
					<label class="field"
						>Envoi du secret au point de jeton
						<select class="inp" bind:value={dTokenAuth} disabled={!write}>
							<option value="client_secret_basic">En-tête HTTP Basic (par défaut)</option>
							<option value="client_secret_post">Corps de la requête (client_secret_post)</option>
						</select>
						<span class="muted small"
							>À changer seulement si l’application ne sait pas utiliser l’en-tête : le journal de LibreDS indique alors
							« SSO request refused » avec « client_secret_post was requested ».</span
						></label
					>
				{/if}
				{#if c.kind === 'web'}
					<div class="stack" style="gap: 4px">
						<label class="row small" style="flex-wrap: nowrap"
							><input type="checkbox" bind:checked={dClientCreds} disabled={!write} /> Autoriser les jetons sans utilisateur (client credentials)</label
						>
						<span class="muted small"
							>Pour les équipements qui vérifient leur identifiant et leur secret de cette façon (pare-feu prévus pour Microsoft
							Entra ID, par exemple). Le jeton obtenu ne contient aucun utilisateur et ne donne pas accès à l’API LibreDS.</span
						>
					</div>
				{/if}
				{#if dError}<div class="alert error">{dError}</div>{/if}
				{#if write}
					<div class="row">
						<button type="submit" class="btnp">Enregistrer</button>
						<button type="button" class="btn danger" onclick={() => remove(c)}>Supprimer</button>
					</div>
				{/if}
				{#if c.kind !== 'service' && c.kind !== 'saml'}
					<fieldset class="field box stack" aria-label="Aperçu du jeton">
						<legend>Aperçu du jeton</legend>
						<span class="muted small">Ce que l’application reçoit pour un utilisateur (jeton d’identité et /userinfo), sans connexion ni jeton émis. Enregistrez d’abord vos changements.</span>
						<div class="row" style="gap: 6px">
							<input
								class="inp"
								style="flex: 1 1 200px"
								bind:value={pUser}
								placeholder="identifiant ou e-mail"
								aria-label="Utilisateur"
								onkeydown={(e) => {
									if (e.key === 'Enter') {
										e.preventDefault();
										runPreview();
									}
								}}
							/>
							<button type="button" class="btn" disabled={!pUser.trim() || pBusy} onclick={runPreview}>Afficher</button>
						</div>
						<div class="row" style="gap: 10px">
							<span class="muted small">openid +</span>
							{#each previewScopes as sc (sc)}
								<label class="small"
									><input
										type="checkbox"
										checked={pScopes.includes(sc)}
										onchange={(e) => (pScopes = e.currentTarget.checked ? [...pScopes, sc] : pScopes.filter((x) => x !== sc))}
									/>
									<span class="mono">{sc}</span></label
								>
							{/each}
						</div>
						{#if pError}<div class="alert error">{pError}</div>{/if}
						{#if preview}
							{#if !preview.allowed}<div class="alert error">Cet utilisateur ne peut pas se connecter à l’application (compte désactivé ou hors des groupes autorisés).</div>{/if}
							<pre class="mono small claims">{JSON.stringify(preview.claims, null, 2)}</pre>
						{/if}
					</fieldset>
				{/if}
			</form>
		{/if}
	</div>

	<section class="card pad stack" style="margin-top: 20px" aria-label="Comptes de service">
		<div class="row" style="justify-content: space-between">
			<div>
				<h2>Comptes de service</h2>
				<p class="muted small" style="margin: 2px 0 0">
					OAuth 2.0 client credentials pour les scripts, agents et API · jeton : <span class="mono">{issuer}/oauth2/token</span>
				</p>
			</div>
			{#if write}<button type="button" class="btn" onclick={() => openCreate('service')}>+ Compte de service</button>{/if}
		</div>
		<div style="overflow-x: auto">
			<table class="t">
				<thead><tr><th>Nom</th><th class="hide-m">Client ID</th><th>Portées</th><th class="hide-m">Authentification</th><th>Utilisé</th><th></th></tr></thead>
				<tbody>
					{#each services as c (c.id)}
						<tr class="clickable" class:sel={selectedId === c.id} onclick={() => select(c)}>
							<td><b>{c.name}</b></td>
							<td class="hide-m mono small">{c.id}</td>
							<td><div class="row" style="gap: 4px">{#each c.scopes as s (s)}<span class="chip" title={scopeLabels[s] ?? s}>{s}</span>{/each}</div></td>
							<td class="hide-m small">Secret client {c.secret_lost ? '(à régénérer)' : c.secret_hint ? `…${c.secret_hint}` : ''}</td>
							<td class="muted">{relative(c.last_used_at)}</td>
							<td style="text-align: right">
								{#if write}<button type="button" class="lnk danger-t" onclick={(e) => { e.stopPropagation(); remove(c); }}>Révoquer</button>{/if}
							</td>
						</tr>
					{:else}
						<tr><td colspan="6" class="muted">Aucun compte de service.</td></tr>
					{/each}
				</tbody>
			</table>
		</div>
		<p class="muted small" style="margin: 0">
			Le jeton obtenu s’utilise comme <span class="mono">Authorization: Bearer</span> sur l’API LibreDS ; ses portées sont des permissions de
			l’API.
		</p>
	</section>
{/if}

{#snippet uriList(label: string, help: string, list: string[], set: (v: string[]) => void, pending: string, setPending: (v: string) => void)}
	<fieldset class="field box">
		<legend>{label}</legend>
		{#each list as u (u)}
			<div class="row uri"><code class="mono">{u}</code>{#if write}<button type="button" class="lnk danger-t small" onclick={() => set(list.filter((x) => x !== u))}>Retirer</button>{/if}</div>
		{:else}<span class="muted small">Aucune.</span>{/each}
		{#if write}
			<div class="row" style="flex-wrap: nowrap">
				<input class="inp mono" value={pending} oninput={(e) => setPending(e.currentTarget.value)} placeholder="https://app.entreprise.fr/callback" aria-label="Ajouter : {label}" />
				<button type="button" class="btn sm" disabled={!pending.trim()} onclick={() => { set(addTo(list, pending)); setPending(''); }}>Ajouter</button>
			</div>
		{/if}
		<span class="muted small">{help}</span>
	</fieldset>
{/snippet}

{#snippet groupPicker()}
	<fieldset class="field box">
		<legend>Groupes autorisés</legend>
		<div class="row" style="gap: 6px">
			{#each dGroups as g (g)}
				<span class="chip">{groupName(g)}{#if write}<button type="button" class="x" aria-label="Retirer {groupName(g)}" onclick={() => (dGroups = dGroups.filter((x) => x !== g))}>✕</button>{/if}</span>
			{:else}<span class="muted small">Aucun groupe sélectionné = tous les utilisateurs du domaine.</span>{/each}
		</div>
		{#if write && groups.length}
			<select class="inp" aria-label="Ajouter un groupe" onchange={(e) => { const v = e.currentTarget.value; if (v && !dGroups.includes(v)) dGroups = [...dGroups, v]; e.currentTarget.value = ''; }}>
				<option value="">Ajouter un groupe…</option>
				{#each groups.filter((g) => !dGroups.includes(g.id) && g.type === 'security') as g (g.id)}<option value={g.id}>{g.name}</option>{/each}
			</select>
		{/if}
	</fieldset>
{/snippet}

{#snippet samlFields(v: SAMLConfig, disabled: boolean)}
	<label class="field">Entity ID<input class="inp mono" bind:value={v.entity_id} placeholder="https://app.entreprise.fr/saml/metadata" {disabled} required /></label>
	<div class="row" style="gap: 12px; align-items: flex-start">
		<label class="field" style="flex: 1 1 200px"
			>Identifiant envoyé (NameID)
			<select class="inp" bind:value={v.name_id} {disabled}>
				{#each Object.entries(nameIDLabels) as [k, label] (k)}<option value={k}>{label}</option>{/each}
			</select></label
		>
		<label class="field" style="flex: 1 1 200px"
			>Noms des attributs
			<select class="inp" bind:value={v.attributes} {disabled}>
				{#each Object.entries(attributesLabels) as [k, label] (k)}<option value={k}>{label}</option>{/each}
			</select></label
		>
	</div>
	<label class="field"
		>Certificat de l’application
		<textarea class="inp mono small" rows="3" bind:value={v.certificate} placeholder="-----BEGIN CERTIFICATE----- (facultatif)" {disabled}></textarea>
		<span class="muted small">Nécessaire pour la déconnexion unique, les demandes signées et le chiffrement des assertions.</span></label
	>
	<div class="row" style="gap: 12px; align-items: flex-start">
		<label class="field" style="flex: 2 1 260px"
			>Service de déconnexion (SLO)<input class="inp mono" bind:value={v.slo_url} placeholder="facultatif" {disabled} /></label
		>
		<label class="field" style="flex: 1 1 140px"
			>Liaison
			<select class="inp" bind:value={v.slo_binding} {disabled}>
				<option value="redirect">HTTP-Redirect</option>
				<option value="post">HTTP-POST</option>
			</select></label
		>
	</div>
	<label class="field"
		>Signature
		<select class="inp" bind:value={v.signing} {disabled}>
			{#each Object.entries(signingLabels) as [k, label] (k)}<option value={k}>{label}</option>{/each}
		</select></label
	>
	<label class="row small" style="flex-wrap: nowrap"><input type="checkbox" bind:checked={v.signed_requests} {disabled} /> Exiger des demandes de connexion signées</label>
	<label class="row small" style="flex-wrap: nowrap"><input type="checkbox" bind:checked={v.encrypt} {disabled} /> Chiffrer les assertions (certificat RSA de l’application)</label>
{/snippet}

{#snippet scopePicker(value: string[], set: (v: string[]) => void, disabled: boolean)}
	<fieldset class="field box">
		<legend>Portées (permissions de l’API)</legend>
		<div class="scopes">
			{#each scopeKeys as s (s)}
				<label class="row small"
					><input type="checkbox" checked={value.includes(s)} {disabled} onchange={(e) => set(e.currentTarget.checked ? [...value, s] : value.filter((x) => x !== s))} />
					<span class="mono">{s}</span> <span class="muted">{scopeLabels[s]}</span></label
				>
			{/each}
		</div>
	</fieldset>
{/snippet}

{#if creating}
	<Modal title={creating === 'service' ? 'Nouveau compte de service' : 'Nouvelle application'} onclose={() => (creating = null)}>
		<form class="stack" onsubmit={create}>
			<label class="field">Nom<input class="inp" bind:value={nName} maxlength="64" placeholder={creating === 'service' ? 'Script de synchronisation' : 'Wiki, messagerie web…'} required /></label>
			{#if creating !== 'service'}
				<fieldset class="field box">
					<legend>Type</legend>
					{#each clientKinds.filter((k) => k.key !== 'service') as k (k.key)}
						<label class="row" style="align-items: flex-start; flex-wrap: nowrap"
							><input type="radio" value={k.key} bind:group={nKind} /> <span><b>{k.label}</b><br /><span class="muted small">{k.help}</span></span></label
						>
					{/each}
				</fieldset>
			{/if}
			{#if nKind === 'saml' && creating !== 'service'}
				<fieldset class="field box">
					<legend>Métadonnées de l’application</legend>
					<textarea class="inp mono small" rows="3" bind:value={nMetadata} placeholder="Collez le XML (EntityDescriptor), ou choisissez le fichier"></textarea>
					<div class="row">
						<button type="button" class="btn sm" disabled={!nMetadata.trim()} onclick={() => importMetadata(nMetadata)}>Lire</button>
						<input type="file" accept=".xml,application/xml,text/xml" aria-label="Fichier de métadonnées" onchange={metadataFile} />
					</div>
					{#if nMetaInfo}<span class="small ok-t">{nMetaInfo}</span>{/if}
					<span class="muted small">Facultatif : remplit les champs ci-dessous, à vérifier avant de créer.</span>
				</fieldset>
				{@render samlFields(nSAML, false)}
				<label class="field"
					>Adresses de retour (ACS)
					<textarea class="inp mono" rows="2" bind:value={nRedirects} placeholder="https://app.entreprise.fr/saml/acs" required></textarea>
					<span class="muted small">Une par ligne, liaison HTTP-POST. La première sert aussi aux connexions lancées depuis Mon espace.</span>
				</label>
				<label class="field">Adresse d’accueil<input class="inp mono" bind:value={nHome} placeholder="facultatif" /></label>
			{:else if creating !== 'service'}
				<label class="field"
					>URLs de redirection
					<textarea class="inp mono" rows="2" bind:value={nRedirects} placeholder="https://app.entreprise.fr/oauth2/callback" required></textarea>
					<span class="muted small">Une par ligne. Exactes, en HTTPS (http seulement pour localhost).</span>
				</label>
				<label class="field"
					>URLs après déconnexion
					<textarea class="inp mono" rows="2" bind:value={nPostLogout} placeholder="facultatif"></textarea>
				</label>
				<label class="field">Adresse d’accueil<input class="inp mono" bind:value={nHome} placeholder="https://app.entreprise.fr (facultatif)" /></label>
			{:else}
				{@render scopePicker(nScopes, (v) => (nScopes = v), false)}
			{/if}
			{#if nError}<div class="alert error">{nError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (creating = null)}>Annuler</button>
				<button type="submit" class="btnp" disabled={!nValid}>Créer</button>
			</div>
		</form>
	</Modal>
{/if}

{#if shown}
	{@const c = shown.client}
	<Modal title={shown.created ? `« ${c.name} » créé` : 'Nouveau secret'} onclose={() => (shown = null)}>
		<div class="stack">
			<p style="margin: 0">Copiez le secret maintenant : il ne sera plus affiché (LibreDS n’en garde qu’une empreinte).</p>
			<dl class="kv small">
				<dt>Émetteur</dt><dd class="mono">{issuer}</dd>
				<dt>Client ID</dt>
				<dd class="row" style="gap: 6px"><code class="mono">{c.id}</code><button type="button" class="lnk small" onclick={() => copy('sid', c.id)}>{copied === 'sid' ? 'Copié' : 'Copier'}</button></dd>
			</dl>
			<code class="otp">{shown.secret}</code>
			<div class="row">
				<button type="button" class="btn" onclick={() => copy('secret', shown!.secret)}>{copied === 'secret' ? 'Copié' : 'Copier le secret'}</button>
				<button type="button" class="btnp" onclick={() => (shown = null)}>J’ai noté</button>
			</div>
			{#if c.kind === 'service'}
				<pre class="mono small snippet">curl -s -u '{c.id}:SECRET' -d grant_type=client_credentials \
  -d 'scope={c.scopes.join(' ')}' {issuer}/oauth2/token</pre>
			{/if}
		</div>
	</Modal>
{/if}

<style>
	.detail { flex: 2 1 360px; min-width: 0; }
	.kv { display: grid; grid-template-columns: max-content 1fr; gap: 8px 20px; margin: 0; }
	.kv dt { color: var(--muted); }
	.kv dd { margin: 0; overflow-wrap: anywhere; }
	.box { border: 1px solid var(--line); border-radius: 10px; padding: 10px 12px; margin: 0; display: grid; gap: 8px; }
	.box legend { padding: 0 4px; font-weight: 600; font-size: 13px; }
	.uri { justify-content: space-between; flex-wrap: nowrap; }
	.uri code { overflow-wrap: anywhere; font-size: 13px; }
	.claims { margin: 0; padding: 10px; overflow-x: auto; background: var(--bg); border-radius: 6px; white-space: pre-wrap; word-break: break-all; }
	.scopes { display: grid; grid-template-columns: repeat(auto-fill, minmax(260px, 1fr)); gap: 4px 12px; }
	.x { border: 0; background: none; cursor: pointer; color: var(--muted); margin-left: 4px; padding: 0; }
	.otp { font-size: 16px; background: #f9fafb; border: 1px solid var(--line); border-radius: 8px; padding: 12px; text-align: center; overflow-wrap: anywhere; word-break: break-all; }
	.snippet { background: #f9fafb; border: 1px solid var(--line); border-radius: 8px; padding: 10px; white-space: pre-wrap; overflow-wrap: anywhere; margin: 0; }
	.danger-t { color: var(--danger); }
	.ok-t { color: var(--ok, #15803d); }
</style>
