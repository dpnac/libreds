<script lang="ts">
	// RADIUS / 802.1X: FreeRADIUS on the controllers, the network devices
	// allowed to query it (clients), who gets access through them
	// (policies, with a VLAN) and the authentications.
	import { onMount } from 'svelte';
	import { api, type DirGroup, type RadiusClient, type RadiusEvent, type RadiusOverview, type RadiusRule } from '#lib/api.ts';
	import { formatDate, radiusMethods, radiusReasons, relative } from '#lib/i18n.ts';
	import { dirErrorText } from '#lib/directory.ts';
	import { fingerprint } from '#lib/format.ts';
	import { can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';
	import Modal from '#lib/components/Modal.svelte';
	import Tacacs from './Tacacs.svelte';

	// RADIUS (Wi-Fi, 802.1X, VPN) or TACACS+ (administrators of network
	// devices), kept in the address (#tacacs).
	let section = $state<'radius' | 'tacacs'>('radius');
	onMount(() => {
		if (location.hash === '#tacacs') section = 'tacacs';
	});
	function showSection(s: 'radius' | 'tacacs') {
		section = s;
		history.replaceState(history.state, '', s === 'tacacs' ? '#tacacs' : location.pathname + location.search);
	}

	let overview = $state<RadiusOverview | null>(null);
	let clients = $state<RadiusClient[]>([]);
	let rules = $state<RadiusRule[]>([]);
	let error = $state('');
	let tab = $state<'clients' | 'rules' | 'log'>('clients');
	const canWrite = $derived(can('policies.write'));

	async function load() {
		try {
			const [o, c, r] = await Promise.all([
				api<RadiusOverview>('GET', '/radius/settings'),
				api<{ clients: RadiusClient[] | null }>('GET', '/radius/clients'),
				api<{ rules: RadiusRule[] | null }>('GET', '/radius/rules')
			]);
			overview = o;
			clients = c.clients ?? [];
			rules = r.rules ?? [];
			error = '';
		} catch (err) {
			error = dirErrorText(err);
		}
	}
	onMount(load);

	async function setEnabled(on: boolean) {
		if (!on && !window.confirm('Désactiver RADIUS ? FreeRADIUS est arrêté sur les contrôleurs : le Wi-Fi d’entreprise, le 802.1X et le VPN qui en dépendent refuseront toute connexion.')) {
			await load();
			return;
		}
		try {
			overview = await api<RadiusOverview>('PUT', '/radius/settings', { enabled: on });
			toast(on ? 'RADIUS activé : les contrôleurs le configurent dans la minute' : 'RADIUS désactivé');
		} catch (err) {
			error = dirErrorText(err);
			await load();
		}
	}

	async function setEAPTLS(on: boolean) {
		try {
			overview = await api<RadiusOverview>('PUT', '/radius/settings', { eap_tls: on });
			toast(on ? 'EAP-TLS activé : les contrôleurs le configurent dans la minute' : 'EAP-TLS désactivé');
		} catch (err) {
			error = dirErrorText(err);
			await load();
		}
	}

	const clientName = (id: string) => clients.find((c) => c.id === id)?.name ?? 'client supprimé';

	type State = [string, string];
	function controllerState(c: RadiusOverview['controllers'][number]): State {
		if (c.error) return ['Erreur', 'bad'];
		if (!c.installed) return ['Non installé', 'warn'];
		if (!c.running) return ['Arrêté', overview?.enabled ? 'bad' : ''];
		return ['En service', 'ok'];
	}

	// ------------------------------------------------------- clients
	let cOpen = $state(false);
	let cEdit = $state<RadiusClient | null>(null);
	let cName = $state('');
	let cAddress = $state('');
	let cDescription = $state('');
	let cRequireMA = $state(true);
	let cOwnSecret = $state(false);
	let cSecret = $state('');
	let cError = $state('');
	// The secret, shown once after a creation or a renewal.
	let shown = $state<{ client: string; secret: string } | null>(null);
	let copied = $state(false);

	function openClient(c: RadiusClient | null) {
		cEdit = c;
		cName = c?.name ?? '';
		cAddress = c?.address ?? '';
		cDescription = c?.description ?? '';
		cRequireMA = c?.require_message_authenticator ?? true;
		cOwnSecret = false;
		cSecret = '';
		cError = '';
		cOpen = true;
	}
	async function saveClient(e: SubmitEvent) {
		e.preventDefault();
		cError = '';
		const body: Record<string, unknown> = {
			name: cName.trim(),
			address: cAddress.trim(),
			description: cDescription.trim(),
			require_message_authenticator: cRequireMA
		};
		try {
			if (cEdit) {
				await api('PATCH', `/radius/clients/${cEdit.id}`, body);
				toast(`Client « ${body.name} » modifié`);
			} else {
				if (cOwnSecret) body.secret = cSecret;
				const r = await api<{ client: RadiusClient; secret: string }>('POST', '/radius/clients', body);
				shown = { client: r.client.name, secret: r.secret };
				copied = false;
			}
			cOpen = false;
			await load();
		} catch (err) {
			cError = dirErrorText(err);
		}
	}
	async function rotate(c: RadiusClient) {
		if (!window.confirm(`Générer un nouveau secret pour « ${c.name} » ? L’ancien cesse de fonctionner dès que les contrôleurs appliquent le nouveau (une minute au plus) : saisissez-le aussitôt sur l’équipement.`)) return;
		try {
			const r = await api<{ client: RadiusClient; secret: string }>('POST', `/radius/clients/${c.id}/secret`);
			shown = { client: r.client.name, secret: r.secret };
			copied = false;
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}
	async function toggleClient(c: RadiusClient) {
		try {
			await api('PATCH', `/radius/clients/${c.id}`, { enabled: !c.enabled });
			toast(`Client « ${c.name} » ${c.enabled ? 'désactivé' : 'activé'}`);
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}
	async function removeClient(c: RadiusClient) {
		if (!window.confirm(`Supprimer le client « ${c.name} » ? Les contrôleurs ne lui répondront plus.`)) return;
		try {
			await api('DELETE', `/radius/clients/${c.id}`);
			toast(`Client « ${c.name} » supprimé`);
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}
	async function copySecret() {
		if (!shown) return;
		await navigator.clipboard.writeText(shown.secret);
		copied = true;
	}

	// ------------------------------------------------------- rules
	let groups = $state<DirGroup[]>([]);
	let rOpen = $state(false);
	let rEdit = $state<RadiusRule | null>(null);
	let rName = $state('');
	let rGroups = $state<string[]>([]);
	let rAll = $state(true);
	let rClients = $state<string[]>([]);
	let rVLAN = $state('');
	let rEnabled = $state(true);
	let rError = $state('');
	let gQuery = $state('');

	async function openRule(r: RadiusRule | null) {
		rEdit = r;
		rName = r?.name ?? '';
		rGroups = r ? [...r.groups] : [];
		rAll = r ? r.clients.length === 0 : true;
		rClients = r ? [...r.clients] : [];
		rVLAN = r?.vlan ?? '';
		rEnabled = r?.enabled ?? true;
		rError = '';
		gQuery = '';
		rOpen = true;
		if (groups.length === 0) {
			try {
				const g = await api<{ groups: DirGroup[] | null }>('GET', '/groups');
				groups = (g.groups ?? []).filter((x) => x.type === 'security').sort((a, b) => a.name.localeCompare(b.name, 'fr'));
			} catch (err) {
				rError = dirErrorText(err);
			}
		}
	}
	const shownGroups = $derived.by(() => {
		const q = gQuery.trim().toLowerCase();
		return q ? groups.filter((g) => g.name.toLowerCase().includes(q) || rGroups.includes(g.name)) : groups;
	});
	async function saveRule(e: SubmitEvent) {
		e.preventDefault();
		rError = '';
		const body = { name: rName.trim(), groups: rGroups, clients: rAll ? [] : rClients, vlan: rVLAN.trim(), enabled: rEnabled };
		try {
			if (rEdit) await api('PATCH', `/radius/rules/${rEdit.id}`, body);
			else await api('POST', '/radius/rules', body);
			toast(`Politique « ${body.name} » enregistrée`);
			rOpen = false;
			await load();
		} catch (err) {
			rError = dirErrorText(err);
		}
	}
	async function toggleRule(r: RadiusRule) {
		try {
			await api('PATCH', `/radius/rules/${r.id}`, { enabled: !r.enabled });
			toast(`Politique « ${r.name} » ${r.enabled ? 'désactivée' : 'activée'}`);
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}
	async function removeRule(r: RadiusRule) {
		if (!window.confirm(`Supprimer la politique « ${r.name} » ? Ses membres perdront l’accès qu’elle donnait (sauf autre politique).`)) return;
		try {
			await api('DELETE', `/radius/rules/${r.id}`);
			toast(`Politique « ${r.name} » supprimée`);
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}
	async function move(i: number, d: -1 | 1) {
		const ids = rules.map((r) => r.id);
		[ids[i], ids[i + d]] = [ids[i + d], ids[i]];
		try {
			rules = (await api<{ rules: RadiusRule[] }>('PUT', '/radius/rules/order', { ids })).rules;
		} catch (err) {
			error = dirErrorText(err);
		}
	}

	// ------------------------------------------------------- log
	let events = $state<RadiusEvent[] | null>(null);
	let more = $state(false);
	let eQuery = $state('');
	let eResult = $state('');
	let eClient = $state('');
	const pageSize = 100;

	async function loadEvents(append = false) {
		const p = new URLSearchParams({ limit: String(pageSize) });
		if (eQuery.trim()) p.set('q', eQuery.trim());
		if (eResult) p.set('result', eResult);
		if (eClient) p.set('client', eClient);
		if (append && events?.length) p.set('before', String(events[events.length - 1].id));
		try {
			const r = await api<{ events: RadiusEvent[] | null }>('GET', `/radius/events?${p}`);
			const got = r.events ?? [];
			events = append && events ? [...events, ...got] : got;
			more = got.length === pageSize;
		} catch (err) {
			error = dirErrorText(err);
		}
	}
	$effect(() => {
		if (tab === 'log' && events === null) loadEvents();
	});
	let searchTimer: ReturnType<typeof setTimeout>;
	function search() {
		clearTimeout(searchTimer);
		searchTimer = setTimeout(() => loadEvents(), 250);
	}
</script>

<svelte:head><title>{section === 'tacacs' ? 'Équipements réseau (TACACS+)' : 'Wi-Fi & VPN (RADIUS)'} — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<div class="muted small">Authentification / Wi-Fi, VPN & réseau</div>
		<h1>{section === 'tacacs' ? 'Équipements réseau (TACACS+)' : 'Wi-Fi & VPN (RADIUS)'}</h1>
		{#if section === 'tacacs'}
			<p>
				Les <a href="/controllers">contrôleurs de domaine</a> authentifient les administrateurs des commutateurs, routeurs et pare-feu avec les
				comptes de l’annuaire (TACACS+), leur donnent un niveau de privilège, autorisent leurs commandes une à une et tracent chacune.
			</p>
		{:else}
			<p>
				FreeRADIUS, installé et configuré par LibreDS sur chaque <a href="/controllers">contrôleur de domaine</a>, authentifie le Wi-Fi d’entreprise
				(WPA2/WPA3-Entreprise), le 802.1X filaire et le VPN avec les comptes de l’annuaire. Les politiques choisissent les groupes autorisés et le
				VLAN attribué.
			</p>
		{/if}
	</div>
	{#if section === 'radius' && canWrite && overview?.enabled}
		{#if tab === 'clients'}<button type="button" class="btnp" onclick={() => openClient(null)}>+ Client RADIUS</button>{/if}
		{#if tab === 'rules'}<button type="button" class="btnp" onclick={() => openRule(null)}>+ Politique</button>{/if}
	{/if}
</div>

<div class="seg" role="tablist" aria-label="Protocole">
	<button type="button" role="tab" aria-selected={section === 'radius'} class:on={section === 'radius'} onclick={() => showSection('radius')}>
		RADIUS <span class="muted small">Wi-Fi, 802.1X, VPN</span>
	</button>
	<button type="button" role="tab" aria-selected={section === 'tacacs'} class:on={section === 'tacacs'} onclick={() => showSection('tacacs')}>
		TACACS+ <span class="muted small">administration des équipements</span>
	</button>
</div>

{#if section === 'tacacs'}
	<Tacacs />
{:else}
{#if error}<div class="alert error" style="margin: 12px 0">{error}</div>{/if}

{#if overview}
	<section class="card pad stack" style="margin: 16px 0">
		<label class="row check">
			<input type="checkbox" checked={overview.enabled} disabled={!canWrite} onchange={(e) => setEnabled(e.currentTarget.checked)} />
			<span><b>Activer RADIUS</b> — chaque contrôleur installe FreeRADIUS (paquet <code>freeradius</code>) et répond sur les ports UDP 1812 et 1813</span>
		</label>
		<label class="row check">
			<input type="checkbox" checked={overview.eap_tls} disabled={!canWrite} onchange={(e) => setEAPTLS(e.currentTarget.checked)} />
			<span
				><b>EAP-TLS par carte à puce</b> — Wi-Fi et VPN avec le certificat de la carte, de la clé PIV ou du token (et son code PIN), sans mot de
				passe ; les politiques du compte de la carte s’appliquent</span
			>
		</label>
		{#if overview.eap_tls && !overview.smartcards}
			<div class="alert info small">Les cartes à puce ne sont pas activées : EAP-TLS ne sera proposé qu’une fois l’autorité des cartes activée (page Cartes à puce).</div>
		{/if}
		<p class="muted small" style="margin: 0">
			Les contrôleurs appliquent les changements à leur synchronisation suivante (une minute au plus). Ouvrez les ports UDP 1812 (authentification)
			et 1813 (comptabilité) des contrôleurs aux équipements réseau. Modifié le {formatDate(overview.updated_at)}{overview.updated_by ? ` par ${overview.updated_by}` : ''}.
		</p>
	</section>

	<div class="cards">
		<section class="card pad stack">
			<h2>Serveurs RADIUS</h2>
			{#each overview.controllers as c (c.controller_id)}
				{@const [label, cls] = controllerState(c)}
				<div class="kv">
					<span><b class="mono">{c.hostname}</b>{#if c.version}<span class="muted small">{' · '}FreeRADIUS {c.version.split('+')[0]}</span>{/if}</span>
					<span class="chip {cls}">{label}</span>
				</div>
				{#if c.error}<div class="alert error small">{c.error}</div>{/if}
				<div class="muted small">
					{#if c.cert_not_after}Certificat {c.self_signed ? 'auto-signé' : 'de la CA interne'} jusqu’au {formatDate(c.cert_not_after)}{' · '}{/if}état reçu {relative(c.reported_at)}
				</div>
			{:else}
				<p class="muted small" style="margin: 0">
					{overview.enabled ? 'Aucun contrôleur n’a encore répondu : les compagnons libreds-dc 0.7.0 ou plus récents configurent FreeRADIUS.' : 'RADIUS n’est pas activé.'}
				</p>
			{/each}
		</section>
		<section class="card pad stack">
			<h2>Certificat du serveur</h2>
			<div class="kv"><span>Nom à vérifier</span><b class="mono">{overview.server_name || '—'}</b></div>
			{#if overview.ca_sha256}
				<div class="kv"><span>Émis par</span><span>CA interne de la console</span></div>
				<div class="muted small mono fp">{fingerprint(overview.ca_sha256)}</div>
				<div><a class="btn sm" href="/api/v1/radius/ca" download="libreds-ca.crt">Télécharger la CA</a></div>
				<p class="muted small" style="margin: 0">
					Les ordinateurs inscrits font déjà confiance à cette CA. Sur les téléphones et tablettes, installez-la puis indiquez le domaine
					<code>{overview.server_name}</code>.
				</p>
			{:else}
				<p class="muted small" style="margin: 0">
					La console n’a pas de CA interne (TLS automatique désactivé) : chaque contrôleur présente un certificat <b>auto-signé</b>, que les
					appareils doivent accepter à la première connexion.
				</p>
			{/if}
		</section>
		<section class="card pad stack">
			<h2>Méthodes</h2>
			<div class="kv"><span>PEAP-MSCHAPv2</span><span class="muted small">Wi-Fi, 802.1X filaire</span></div>
			<div class="kv"><span>PAP, MS-CHAP</span><span class="muted small">VPN, équipements</span></div>
			<div class="kv">
				<span>EAP-TLS</span>
				{#if overview.eap_tls && overview.smartcards}<span class="muted small">carte à puce, clé PIV, token</span>{:else}<span class="chip">désactivé</span>{/if}
			</div>
			<p class="muted small" style="margin: 0">Identifiant et mot de passe de l’annuaire : <code>identifiant</code>, <code>DOMAINE\identifiant</code> ou <code>identifiant@domaine</code>.</p>
		</section>
	</div>

	<div class="pills" role="tablist" style="margin: 18px 0 12px">
		{#each [['clients', `Clients RADIUS · ${clients.length}`], ['rules', `Politiques · ${rules.length}`], ['log', 'Journal']] as [k, label] (k)}
			<button type="button" role="tab" aria-selected={tab === k} class="pill" class:on={tab === k} onclick={() => (tab = k as typeof tab)}>{label}</button>
		{/each}
	</div>

	{#if tab === 'clients'}
		<section class="card">
			<div style="overflow-x: auto">
				<table class="t" style="min-width: 760px">
					<thead><tr><th>Client</th><th>Adresse</th><th>Secret partagé</th><th>Dernière requête</th><th>État</th>{#if canWrite}<th></th>{/if}</tr></thead>
					<tbody>
						{#each clients as c (c.id)}
							<tr class:off={!c.enabled}>
								<td><b>{c.name}</b>{#if c.description}<div class="muted small">{c.description}</div>{/if}</td>
								<td class="mono">{c.address}</td>
								<td class="small">
									••••{c.secret_hint} <span class="muted">· modifié {relative(c.updated_at)}</span>
									{#if !c.require_message_authenticator}<div><span class="chip warn" title="Message-Authenticator exigé seulement après l’avoir reçu une fois (BlastRADIUS)">Message-Authenticator non exigé</span></div>{/if}
								</td>
								<td class="small">{c.last_seen_at ? relative(c.last_seen_at) : '—'}</td>
								<td>{#if c.enabled}<span class="chip ok">actif</span>{:else}<span class="chip">désactivé</span>{/if}</td>
								{#if canWrite}
									<td style="text-align: right; white-space: nowrap">
										<button type="button" class="lnk" onclick={() => openClient(c)}>Modifier</button> ·
										<button type="button" class="lnk" onclick={() => rotate(c)}>Nouveau secret</button> ·
										<button type="button" class="lnk" onclick={() => toggleClient(c)}>{c.enabled ? 'Désactiver' : 'Activer'}</button> ·
										<button type="button" class="lnk bad-t" onclick={() => removeClient(c)}>Supprimer</button>
									</td>
								{/if}
							</tr>
						{:else}
							<tr><td colspan="6" class="muted small">Aucun client : ajoutez les bornes Wi-Fi, commutateurs et passerelles VPN qui interrogeront les contrôleurs.</td></tr>
						{/each}
					</tbody>
				</table>
			</div>
		</section>
	{:else if tab === 'rules'}
		<p class="muted small" style="margin: 0 0 10px">
			Évaluées dans l’ordre : la première dont les groupes contiennent le compte (groupes imbriqués compris) et qui couvre le client donne
			l’accès et attribue son VLAN. Aucune politique ne correspond : accès refusé. Les comptes désactivés n’y figurent jamais.
		</p>
		<section class="card">
			<div style="overflow-x: auto">
				<table class="t" style="min-width: 760px">
					<thead><tr><th></th><th>Politique</th><th>Groupes</th><th>Clients</th><th>VLAN</th><th>État</th>{#if canWrite}<th></th>{/if}</tr></thead>
					<tbody>
						{#each rules as r, i (r.id)}
							<tr class:off={!r.enabled}>
								<td style="white-space: nowrap; width: 1%">
									{#if canWrite}
										<button type="button" class="mv" aria-label="Monter" disabled={i === 0} onclick={() => move(i, -1)}>↑</button>
										<button type="button" class="mv" aria-label="Descendre" disabled={i === rules.length - 1} onclick={() => move(i, 1)}>↓</button>
									{:else}<span class="muted small">{i + 1}</span>{/if}
								</td>
								<td><b>{r.name}</b></td>
								<td>{r.groups.join(', ')}</td>
								<td class="small">{r.clients.length ? r.clients.map(clientName).join(', ') : 'Tous les clients'}</td>
								<td>{#if r.vlan}<span class="chip accent mono">{r.vlan}</span>{:else}<span class="muted small">celui de l’équipement</span>{/if}</td>
								<td>{#if r.enabled}<span class="chip ok">active</span>{:else}<span class="chip">désactivée</span>{/if}</td>
								{#if canWrite}
									<td style="text-align: right; white-space: nowrap">
										<button type="button" class="lnk" onclick={() => openRule(r)}>Modifier</button> ·
										<button type="button" class="lnk" onclick={() => toggleRule(r)}>{r.enabled ? 'Désactiver' : 'Activer'}</button> ·
										<button type="button" class="lnk bad-t" onclick={() => removeRule(r)}>Supprimer</button>
									</td>
								{/if}
							</tr>
						{:else}
							<tr><td colspan="7" class="muted small">Aucune politique : toute authentification est refusée.</td></tr>
						{/each}
					</tbody>
				</table>
			</div>
		</section>
	{:else}
		<div class="row" style="margin-bottom: 10px">
			<input class="inp" style="max-width: 280px" type="search" placeholder="Compte ou adresse MAC…" aria-label="Rechercher" bind:value={eQuery} oninput={search} />
			<select class="inp" style="max-width: 180px" aria-label="Résultat" bind:value={eResult} onchange={() => loadEvents()}>
				<option value="">Tous les résultats</option>
				<option value="accept">Acceptées</option>
				<option value="reject">Refusées</option>
			</select>
			<select class="inp" style="max-width: 220px" aria-label="Client" bind:value={eClient} onchange={() => loadEvents()}>
				<option value="">Tous les clients</option>
				{#each clients as c (c.id)}<option value={c.id}>{c.name}</option>{/each}
			</select>
			<button type="button" class="btn sm" onclick={() => loadEvents()}>Actualiser</button>
		</div>
		<section class="card">
			<div style="overflow-x: auto">
				<table class="t" style="min-width: 900px">
					<thead><tr><th>Quand</th><th>Compte</th><th>Client</th><th>Méthode</th><th>Résultat</th><th>VLAN</th><th>Contrôleur</th></tr></thead>
					<tbody>
						{#each events ?? [] as e (e.id)}
							<tr>
								<td class="small" title={formatDate(e.at)}>{relative(e.at)}</td>
								<td><b>{e.username}</b>{#if e.mac}<div class="muted small mono">{e.mac}</div>{/if}</td>
								<td class="small">{e.client || '—'}</td>
								<td class="small">{radiusMethods[e.method] ?? e.method}</td>
								<td>
									{#if e.result === 'accept'}<span class="chip ok">Acceptée</span>{#if e.rule}<div class="muted small">{e.rule}</div>{/if}
									{:else}<span class="chip bad">Refusée · {radiusReasons[e.reason] ?? e.reason}</span>{/if}
								</td>
								<td>{#if e.vlan}<span class="mono">{e.vlan}</span>{:else}<span class="muted">—</span>{/if}</td>
								<td class="small mono">{e.controller}</td>
							</tr>
						{:else}
							<tr><td colspan="7" class="muted small">{events === null ? 'Chargement…' : 'Aucune authentification.'}</td></tr>
						{/each}
					</tbody>
				</table>
			</div>
		</section>
		{#if more}<div style="margin-top: 10px"><button type="button" class="btn sm" onclick={() => loadEvents(true)}>Plus ancien</button></div>{/if}
		<p class="muted small">Conservé 90 jours. Les refus d’un équipement inconnu ou d’un secret erroné n’atteignent pas LibreDS : voyez le journal de FreeRADIUS (<code>journalctl -u freeradius</code>).</p>
	{/if}
{/if}
{/if}

{#if cOpen}
	<Modal title={cEdit ? `Modifier « ${cEdit.name} »` : 'Nouveau client RADIUS'} onclose={() => (cOpen = false)}>
		<form class="stack" onsubmit={saveClient}>
			<label class="field">Nom<input class="inp" bind:value={cName} maxlength="64" placeholder="Bornes Wi-Fi de l’accueil" required /></label>
			<label class="field">
				Adresse ou réseau IPv4
				<input class="inp mono" bind:value={cAddress} placeholder="192.0.2.10 ou 192.0.2.0/24" required />
				<span class="muted small">Adresse source des requêtes de l’équipement (ou de son contrôleur Wi-Fi), vue par les contrôleurs de domaine.</span>
			</label>
			<label class="field">Description<input class="inp" bind:value={cDescription} maxlength="256" placeholder="Bâtiment A, rez-de-chaussée" /></label>
			<label class="row" style="align-items: flex-start; flex-wrap: nowrap; gap: 10px">
				<input type="checkbox" bind:checked={cRequireMA} style="margin-top: 3px; flex: none" />
				<span>
					Exiger Message-Authenticator (recommandé)
					<span class="muted small" style="display: block">Protège contre BlastRADIUS (CVE-2024-3596) : les requêtes sans cet attribut sont ignorées. Décochez seulement pour un équipement ancien qui ne l’envoie pas en PAP ou MS-CHAP ; FreeRADIUS l’exige alors dès qu’il l’a reçu une fois.</span>
				</span>
			</label>
			{#if !cEdit}
				<fieldset class="box">
					<legend>Secret partagé</legend>
					<label class="row"><input type="radio" name="sec" value={false} bind:group={cOwnSecret} /> Généré par LibreDS (24 caractères, recommandé)</label>
					<label class="row"><input type="radio" name="sec" value={true} bind:group={cOwnSecret} /> Saisi (secret déjà configuré sur l’équipement)</label>
					{#if cOwnSecret}
						<input class="inp mono" type="password" autocomplete="new-password" bind:value={cSecret} placeholder="8 à 128 caractères, sans espace, guillemet, \ ni $" aria-label="Secret partagé" />
					{/if}
					<span class="muted small">Il est affiché une seule fois, puis conservé chiffré pour les contrôleurs.</span>
				</fieldset>
			{/if}
			{#if cError}<div class="alert error">{cError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (cOpen = false)}>Annuler</button>
				<button type="submit" class="btnp" disabled={!cName.trim() || !cAddress.trim() || (!cEdit && cOwnSecret && cSecret.length < 8)}>{cEdit ? 'Enregistrer' : 'Ajouter'}</button>
			</div>
		</form>
	</Modal>
{/if}

{#if shown}
	<Modal title={`Secret partagé de « ${shown.client} »`} onclose={() => (shown = null)}>
		<div class="stack">
			<div class="alert warn small">Copiez-le maintenant et saisissez-le sur l’équipement : il ne sera plus affiché.</div>
			<div class="code-row">
				<code class="mono secret">{shown.secret}</code>
				<button type="button" class="btn sm" onclick={copySecret}>{copied ? 'Copié' : 'Copier'}</button>
			</div>
			<p class="muted small" style="margin: 0">
				Sur l’équipement : serveurs RADIUS = les adresses des contrôleurs de domaine, port 1812 (comptabilité 1813), ce secret.
			</p>
			<div class="row" style="justify-content: flex-end"><button type="button" class="btnp" onclick={() => (shown = null)}>J’ai copié le secret</button></div>
		</div>
	</Modal>
{/if}

{#if rOpen}
	<Modal title={rEdit ? `Modifier « ${rEdit.name} »` : 'Nouvelle politique RADIUS'} onclose={() => (rOpen = false)}>
		<form class="stack" onsubmit={saveRule}>
			<label class="field">Nom<input class="inp" bind:value={rName} maxlength="64" placeholder="Personnel" required /></label>
			<fieldset class="box">
				<legend>Groupes</legend>
				<input class="inp" type="search" placeholder="Rechercher un groupe…" aria-label="Rechercher un groupe" bind:value={gQuery} />
				<div class="list">
					{#each shownGroups as g (g.id)}
						<label class="row"><input type="checkbox" value={g.name} bind:group={rGroups} /> {g.name}{#if g.description}<span class="muted small"> — {g.description}</span>{/if}</label>
					{:else}
						<span class="muted small">Aucun groupe de sécurité.</span>
					{/each}
				</div>
				<span class="muted small">« Domain Users » couvre tous les comptes actifs.</span>
			</fieldset>
			<fieldset class="box">
				<legend>Clients</legend>
				<label class="row"><input type="radio" name="cl" value={true} bind:group={rAll} /> Tous les clients, y compris ceux ajoutés plus tard</label>
				<label class="row"><input type="radio" name="cl" value={false} bind:group={rAll} /> Clients choisis</label>
				{#if !rAll}
					<div class="list">
						{#each clients as c (c.id)}
							<label class="row"><input type="checkbox" value={c.id} bind:group={rClients} /> {c.name} <span class="muted small mono">{c.address}</span></label>
						{:else}
							<span class="muted small">Aucun client.</span>
						{/each}
					</div>
				{/if}
			</fieldset>
			<label class="field">
				VLAN attribué
				<input class="inp mono" bind:value={rVLAN} maxlength="32" placeholder="20, ou un nom de VLAN" />
				<span class="muted small">Numéro (1 à 4094) ou nom ; vide : l’équipement garde son VLAN par défaut.</span>
			</label>
			<label class="row"><input type="checkbox" bind:checked={rEnabled} /> Politique active</label>
			{#if rError}<div class="alert error">{rError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (rOpen = false)}>Annuler</button>
				<button type="submit" class="btnp" disabled={!rName.trim() || rGroups.length === 0 || (!rAll && rClients.length === 0)}>Enregistrer</button>
			</div>
		</form>
	</Modal>
{/if}

<style>
	.seg { display: inline-flex; border: 1px solid var(--border); border-radius: 10px; background: var(--surface); padding: 3px; gap: 3px; margin-top: 14px; flex-wrap: wrap; }
	.seg button { font: inherit; font-size: 14px; font-weight: 600; border: 0; background: transparent; border-radius: 7px; padding: 7px 14px; cursor: pointer; color: var(--text); }
	.seg button.on { background: var(--accent-bg); color: var(--link); }
	.seg .small { font-weight: 400; margin-left: 4px; }
	.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; }
	.kv { display: flex; justify-content: space-between; align-items: center; gap: 10px; font-size: 14px; }
	.fp { overflow-wrap: anywhere; }
	.pills { display: flex; flex-wrap: wrap; gap: 6px; }
	.pill { font: inherit; font-size: 13px; border: 1px solid var(--border); background: var(--surface); border-radius: 999px; padding: 5px 12px; cursor: pointer; color: var(--text); }
	.pill.on { background: var(--accent-bg); border-color: #c7d2fe; color: var(--link); font-weight: 600; }
	.box { border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; margin: 0; display: grid; gap: 6px; font-size: 13px; }
	.box legend { padding: 0 4px; font-weight: 500; }
	.list { max-height: 200px; overflow-y: auto; display: grid; gap: 4px; }
	.off td { opacity: 0.6; }
	.bad-t { color: var(--danger); }
	.mv { font: inherit; border: 1px solid var(--border); background: var(--surface); border-radius: 6px; width: 26px; height: 26px; cursor: pointer; }
	.mv:disabled { opacity: 0.35; cursor: default; }
	.code-row { display: flex; gap: 8px; align-items: center; }
	.code-row code { flex: 1; min-width: 0; background: #f9fafb; border: 1px solid var(--line); border-radius: 6px; padding: 8px 10px; overflow-wrap: anywhere; }
	.secret { font-size: 16px; letter-spacing: 0.04em; }
	.check { align-items: flex-start; }
</style>
