<script lang="ts">
	// TACACS+: the companions serve it on TCP 49 for the administrators of
	// network devices (switches, routers, firewalls): sign-in with the
	// directory's accounts, privilege level and commands per rule, and the
	// log of sign-ins, commands and accounting.
	import { onMount } from 'svelte';
	import { api, type DirGroup, type TacacsDevice, type TacacsEvent, type TacacsOverview, type TacacsRule } from '#lib/api.ts';
	import { formatDate, relative, tacacsAccounting, tacacsKinds, tacacsReasons } from '#lib/i18n.ts';
	import { dirErrorText } from '#lib/directory.ts';
	import { can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';
	import Modal from '#lib/components/Modal.svelte';

	let overview = $state<TacacsOverview | null>(null);
	let devices = $state<TacacsDevice[]>([]);
	let rules = $state<TacacsRule[]>([]);
	let error = $state('');
	let tab = $state<'devices' | 'rules' | 'log'>('devices');
	const canWrite = $derived(can('policies.write'));

	async function load() {
		try {
			const [o, d, r] = await Promise.all([
				api<TacacsOverview>('GET', '/tacacs/settings'),
				api<{ devices: TacacsDevice[] | null }>('GET', '/tacacs/devices'),
				api<{ rules: TacacsRule[] | null }>('GET', '/tacacs/rules')
			]);
			overview = o;
			devices = d.devices ?? [];
			rules = r.rules ?? [];
			error = '';
		} catch (err) {
			error = dirErrorText(err);
		}
	}
	onMount(load);

	async function setEnabled(on: boolean) {
		if (!on && !window.confirm('Désactiver TACACS+ ? Les contrôleurs cessent d’écouter sur le port 49 : les équipements réseau n’accepteront plus que leurs comptes locaux de secours.')) {
			await load();
			return;
		}
		try {
			const s = await api<TacacsOverview>('PUT', '/tacacs/settings', { enabled: on });
			overview = s;
			toast(on ? 'TACACS+ activé : les contrôleurs l’ouvrent dans la minute' : 'TACACS+ désactivé');
		} catch (err) {
			error = dirErrorText(err);
			await load();
		}
	}

	const deviceName = (id: string) => devices.find((d) => d.id === id)?.name ?? 'équipement supprimé';

	function controllerState(c: TacacsOverview['controllers'][number]): [string, string] {
		if (c.error) return ['Erreur', 'bad'];
		if (!c.running) return ['Arrêté', overview?.enabled ? 'bad' : ''];
		return ['En service', 'ok'];
	}

	// ------------------------------------------------------- devices
	let dOpen = $state(false);
	let dEdit = $state<TacacsDevice | null>(null);
	let dName = $state('');
	let dAddress = $state('');
	let dDescription = $state('');
	let dOwnSecret = $state(false);
	let dSecret = $state('');
	let dError = $state('');
	let shown = $state<{ device: string; secret: string } | null>(null);
	let copied = $state(false);

	function openDevice(d: TacacsDevice | null) {
		dEdit = d;
		dName = d?.name ?? '';
		dAddress = d?.address ?? '';
		dDescription = d?.description ?? '';
		dOwnSecret = false;
		dSecret = '';
		dError = '';
		dOpen = true;
	}
	async function saveDevice(e: SubmitEvent) {
		e.preventDefault();
		dError = '';
		const body: Record<string, unknown> = { name: dName.trim(), address: dAddress.trim(), description: dDescription.trim() };
		try {
			if (dEdit) {
				await api('PATCH', `/tacacs/devices/${dEdit.id}`, body);
				toast(`Équipement « ${body.name} » modifié`);
			} else {
				if (dOwnSecret) body.secret = dSecret;
				const r = await api<{ device: TacacsDevice; secret: string }>('POST', '/tacacs/devices', body);
				shown = { device: r.device.name, secret: r.secret };
				copied = false;
			}
			dOpen = false;
			await load();
		} catch (err) {
			dError = dirErrorText(err);
		}
	}
	async function rotate(d: TacacsDevice) {
		if (!window.confirm(`Générer un nouveau secret pour « ${d.name} » ? L’ancien cesse de fonctionner dès que les contrôleurs appliquent le nouveau (une minute au plus) : saisissez-le aussitôt sur l’équipement.`)) return;
		try {
			const r = await api<{ device: TacacsDevice; secret: string }>('POST', `/tacacs/devices/${d.id}/secret`);
			shown = { device: r.device.name, secret: r.secret };
			copied = false;
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}
	async function toggleDevice(d: TacacsDevice) {
		try {
			await api('PATCH', `/tacacs/devices/${d.id}`, { enabled: !d.enabled });
			toast(`Équipement « ${d.name} » ${d.enabled ? 'désactivé' : 'activé'}`);
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}
	async function removeDevice(d: TacacsDevice) {
		if (!window.confirm(`Supprimer l’équipement « ${d.name} » ? Les contrôleurs ne lui répondront plus.`)) return;
		try {
			await api('DELETE', `/tacacs/devices/${d.id}`);
			toast(`Équipement « ${d.name} » supprimé`);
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
	let rEdit = $state<TacacsRule | null>(null);
	let rName = $state('');
	let rGroups = $state<string[]>([]);
	let rAll = $state(true);
	let rDevices = $state<string[]>([]);
	let rPrivilege = $state(15);
	let rAllow = $state('');
	let rDeny = $state('');
	let rEnabled = $state(true);
	let rError = $state('');
	let gQuery = $state('');

	async function openRule(r: TacacsRule | null) {
		rEdit = r;
		rName = r?.name ?? '';
		rGroups = r ? [...r.groups] : [];
		rAll = r ? r.devices.length === 0 : true;
		rDevices = r ? [...r.devices] : [];
		rPrivilege = r?.privilege ?? 15;
		rAllow = r ? r.allow_commands.join('\n') : '';
		rDeny = r ? r.deny_commands.join('\n') : '';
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
	const lines = (s: string) => s.split('\n').map((l) => l.trim()).filter(Boolean);
	async function saveRule(e: SubmitEvent) {
		e.preventDefault();
		rError = '';
		const body = {
			name: rName.trim(),
			groups: rGroups,
			devices: rAll ? [] : rDevices,
			privilege: Number(rPrivilege),
			allow_commands: lines(rAllow),
			deny_commands: lines(rDeny),
			enabled: rEnabled
		};
		try {
			if (rEdit) await api('PATCH', `/tacacs/rules/${rEdit.id}`, body);
			else await api('POST', '/tacacs/rules', body);
			toast(`Règle « ${body.name} » enregistrée`);
			rOpen = false;
			await load();
		} catch (err) {
			rError = dirErrorText(err);
		}
	}
	async function toggleRule(r: TacacsRule) {
		try {
			await api('PATCH', `/tacacs/rules/${r.id}`, { enabled: !r.enabled });
			toast(`Règle « ${r.name} » ${r.enabled ? 'désactivée' : 'activée'}`);
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}
	async function removeRule(r: TacacsRule) {
		if (!window.confirm(`Supprimer la règle « ${r.name} » ? Ses membres perdront l’accès qu’elle donnait (sauf autre règle).`)) return;
		try {
			await api('DELETE', `/tacacs/rules/${r.id}`);
			toast(`Règle « ${r.name} » supprimée`);
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}
	async function move(i: number, d: -1 | 1) {
		const ids = rules.map((r) => r.id);
		[ids[i], ids[i + d]] = [ids[i + d], ids[i]];
		try {
			rules = (await api<{ rules: TacacsRule[] }>('PUT', '/tacacs/rules/order', { ids })).rules;
		} catch (err) {
			error = dirErrorText(err);
		}
	}
	function commandsSummary(r: TacacsRule): string {
		if (!r.allow_commands.length && !r.deny_commands.length) return 'Toutes';
		const parts = [];
		if (r.allow_commands.length) parts.push(r.allow_commands.join(', '));
		else parts.push('Toutes');
		if (r.deny_commands.length) parts.push('sauf ' + r.deny_commands.join(', '));
		return parts.join(' ');
	}

	// ------------------------------------------------------- log
	let events = $state<TacacsEvent[] | null>(null);
	let more = $state(false);
	let eQuery = $state('');
	let eKind = $state('');
	let eResult = $state('');
	let eDevice = $state('');
	const pageSize = 100;

	async function loadEvents(append = false) {
		const p = new URLSearchParams({ limit: String(pageSize) });
		if (eQuery.trim()) p.set('q', eQuery.trim());
		if (eKind) p.set('kind', eKind);
		if (eResult) p.set('result', eResult);
		if (eDevice) p.set('device', eDevice);
		if (append && events?.length) p.set('before', String(events[events.length - 1].id));
		try {
			const r = await api<{ events: TacacsEvent[] | null }>('GET', `/tacacs/events?${p}`);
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

{#if error}<div class="alert error" style="margin: 12px 0">{error}</div>{/if}

{#if overview}
	<section class="card pad stack" style="margin: 16px 0">
		<label class="row check">
			<input type="checkbox" checked={overview.enabled} disabled={!canWrite} onchange={(e) => setEnabled(e.currentTarget.checked)} />
			<span><b>Activer TACACS+</b> — le compagnon <code>libreds-dc</code> de chaque contrôleur répond sur le port TCP {overview.port} (authentification, autorisation et comptabilité)</span>
		</label>
		<p class="muted small" style="margin: 0">
			Pour les administrateurs des commutateurs, routeurs et pare-feu : connexion avec le compte de l’annuaire, niveau de privilège et commandes
			selon les règles, chaque commande tracée. Ouvrez le port TCP {overview.port} des contrôleurs aux équipements. Modifié le
			{formatDate(overview.updated_at)}{overview.updated_by ? ` par ${overview.updated_by}` : ''}.
		</p>
	</section>

	<div class="cards">
		<section class="card pad stack">
			<h2>Serveurs TACACS+</h2>
			{#each overview.controllers as c (c.controller_id)}
				{@const [label, cls] = controllerState(c)}
				<div class="kv">
					<b class="mono">{c.hostname}</b>
					<span class="chip {cls}">{label}</span>
				</div>
				{#if c.error}<div class="alert error small">{c.error}</div>{/if}
				<div class="muted small">état reçu {relative(c.reported_at)}</div>
			{:else}
				<p class="muted small" style="margin: 0">
					{overview.enabled ? 'Aucun contrôleur n’a encore répondu : les compagnons libreds-dc 0.7.5 ou plus récents servent TACACS+.' : 'TACACS+ n’est pas activé.'}
				</p>
			{/each}
		</section>
		<section class="card pad stack">
			<h2>Connexion</h2>
			<div class="kv"><span>PAP, ASCII (login)</span><span class="muted small">mot de passe de l’annuaire</span></div>
			<div class="kv"><span>Privilège</span><span class="muted small"><code>priv-lvl</code> de la règle (0 à 15)</span></div>
			<div class="kv"><span>Commandes</span><span class="muted small">autorisées une à une</span></div>
			<p class="muted small" style="margin: 0">
				Identifiant : <code>identifiant</code>, <code>DOMAINE\identifiant</code> ou <code>identifiant@domaine</code>. Le secret partagé masque le
				contenu des paquets (MD5, RFC 8907) sans le chiffrer réellement : gardez TACACS+ sur un réseau d’administration.
			</p>
		</section>
	</div>

	<div class="row between" style="margin: 18px 0 12px">
		<div class="pills" role="tablist">
			{#each [['devices', `Équipements · ${devices.length}`], ['rules', `Règles · ${rules.length}`], ['log', 'Journal']] as [k, label] (k)}
				<button type="button" role="tab" aria-selected={tab === k} class="pill" class:on={tab === k} onclick={() => (tab = k as typeof tab)}>{label}</button>
			{/each}
		</div>
		{#if canWrite && overview.enabled}
			{#if tab === 'devices'}<button type="button" class="btnp" onclick={() => openDevice(null)}>+ Équipement</button>{/if}
			{#if tab === 'rules'}<button type="button" class="btnp" onclick={() => openRule(null)}>+ Règle</button>{/if}
		{/if}
	</div>

	{#if tab === 'devices'}
		<section class="card">
			<div style="overflow-x: auto">
				<table class="t" style="min-width: 760px">
					<thead><tr><th>Équipement</th><th>Adresse</th><th>Secret partagé</th><th>Dernière requête</th><th>État</th>{#if canWrite}<th></th>{/if}</tr></thead>
					<tbody>
						{#each devices as d (d.id)}
							<tr class:off={!d.enabled}>
								<td><b>{d.name}</b>{#if d.description}<div class="muted small">{d.description}</div>{/if}</td>
								<td class="mono">{d.address}</td>
								<td class="small">••••{d.secret_hint} <span class="muted">· modifié {relative(d.updated_at)}</span></td>
								<td class="small">{d.last_seen_at ? relative(d.last_seen_at) : '—'}</td>
								<td>{#if d.enabled}<span class="chip ok">actif</span>{:else}<span class="chip">désactivé</span>{/if}</td>
								{#if canWrite}
									<td style="text-align: right; white-space: nowrap">
										<button type="button" class="lnk" onclick={() => openDevice(d)}>Modifier</button> ·
										<button type="button" class="lnk" onclick={() => rotate(d)}>Nouveau secret</button> ·
										<button type="button" class="lnk" onclick={() => toggleDevice(d)}>{d.enabled ? 'Désactiver' : 'Activer'}</button> ·
										<button type="button" class="lnk bad-t" onclick={() => removeDevice(d)}>Supprimer</button>
									</td>
								{/if}
							</tr>
						{:else}
							<tr><td colspan="6" class="muted small">Aucun équipement : ajoutez les commutateurs, routeurs et pare-feu qui interrogeront les contrôleurs.</td></tr>
						{/each}
					</tbody>
				</table>
			</div>
		</section>
	{:else if tab === 'rules'}
		<p class="muted small" style="margin: 0 0 10px">
			Évaluées dans l’ordre : la première dont les groupes contiennent le compte (groupes imbriqués compris) et qui couvre l’équipement donne
			son niveau de privilège et ses commandes. Aucune règle ne correspond : connexion refusée, même avec le bon mot de passe.
		</p>
		<section class="card">
			<div style="overflow-x: auto">
				<table class="t" style="min-width: 860px">
					<thead><tr><th></th><th>Règle</th><th>Groupes</th><th>Équipements</th><th>Privilège</th><th>Commandes</th><th>État</th>{#if canWrite}<th></th>{/if}</tr></thead>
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
								<td class="small">{r.devices.length ? r.devices.map(deviceName).join(', ') : 'Tous les équipements'}</td>
								<td><span class="chip accent mono">{r.privilege}</span></td>
								<td class="small mono cmds">{commandsSummary(r)}</td>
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
							<tr><td colspan="8" class="muted small">Aucune règle : toute connexion est refusée.</td></tr>
						{/each}
					</tbody>
				</table>
			</div>
		</section>
	{:else}
		<div class="row" style="margin-bottom: 10px; flex-wrap: wrap">
			<input class="inp" style="max-width: 260px" type="search" placeholder="Compte, commande ou adresse…" aria-label="Rechercher" bind:value={eQuery} oninput={search} />
			<select class="inp" style="max-width: 170px" aria-label="Type" bind:value={eKind} onchange={() => loadEvents()}>
				<option value="">Tous les types</option>
				{#each Object.entries(tacacsKinds) as [k, label] (k)}<option value={k}>{label}</option>{/each}
			</select>
			<select class="inp" style="max-width: 170px" aria-label="Résultat" bind:value={eResult} onchange={() => loadEvents()}>
				<option value="">Tous les résultats</option>
				<option value="accept">Acceptés</option>
				<option value="reject">Refusés</option>
			</select>
			<select class="inp" style="max-width: 220px" aria-label="Équipement" bind:value={eDevice} onchange={() => loadEvents()}>
				<option value="">Tous les équipements</option>
				{#each devices as d (d.id)}<option value={d.id}>{d.name}</option>{/each}
			</select>
			<button type="button" class="btn sm" onclick={() => loadEvents()}>Actualiser</button>
		</div>
		<section class="card">
			<div style="overflow-x: auto">
				<table class="t" style="min-width: 900px">
					<thead><tr><th>Quand</th><th>Compte</th><th>Équipement</th><th>Type</th><th>Commande</th><th>Résultat</th><th>Contrôleur</th></tr></thead>
					<tbody>
						{#each events ?? [] as e (e.id)}
							<tr>
								<td class="small" title={formatDate(e.at)}>{relative(e.at)}</td>
								<td><b>{e.username || '—'}</b>{#if e.remote}<div class="muted small mono">depuis {e.remote}</div>{/if}</td>
								<td class="small">{e.device || '—'}</td>
								<td class="small">{tacacsKinds[e.kind] ?? e.kind}{#if e.privilege}<span class="muted">{' · '}niv. {e.privilege}</span>{/if}</td>
								<td class="small mono cmds">{e.command || '—'}</td>
								<td>
									{#if e.result === 'accept'}<span class="chip ok">Accepté</span>{#if e.rule}<div class="muted small">{e.rule}</div>{/if}
									{:else if e.result === 'reject'}<span class="chip bad">Refusé · {tacacsReasons[e.reason] ?? e.reason}</span>
									{:else}<span class="chip">{tacacsAccounting[e.result] ?? e.result}</span>{/if}
								</td>
								<td class="small mono">{e.controller}</td>
							</tr>
						{:else}
							<tr><td colspan="7" class="muted small">{events === null ? 'Chargement…' : 'Aucun événement.'}</td></tr>
						{/each}
					</tbody>
				</table>
			</div>
		</section>
		{#if more}<div style="margin-top: 10px"><button type="button" class="btn sm" onclick={() => loadEvents(true)}>Plus ancien</button></div>{/if}
		<p class="muted small">
			Conservé 90 jours. Les connexions d’une adresse inconnue n’atteignent pas LibreDS : le compagnon les signale dans son journal
			(<code>journalctl -u libreds-dc</code>).
		</p>
	{/if}
{/if}

{#if dOpen}
	<Modal title={dEdit ? `Modifier « ${dEdit.name} »` : 'Nouvel équipement TACACS+'} onclose={() => (dOpen = false)}>
		<form class="stack" onsubmit={saveDevice}>
			<label class="field">Nom<input class="inp" bind:value={dName} maxlength="64" placeholder="Commutateur cœur" required /></label>
			<label class="field">
				Adresse ou réseau (IPv4 ou IPv6)
				<input class="inp mono" bind:value={dAddress} placeholder="192.0.2.10, 192.0.2.0/24 ou 2001:db8::10" required />
				<span class="muted small">Adresse source des connexions de l’équipement (interface de gestion), vue par les contrôleurs de domaine.</span>
			</label>
			<label class="field">Description<input class="inp" bind:value={dDescription} maxlength="256" placeholder="Salle serveurs, baie 2" /></label>
			{#if !dEdit}
				<fieldset class="box">
					<legend>Secret partagé</legend>
					<label class="row"><input type="radio" name="tsec" value={false} bind:group={dOwnSecret} /> Généré par LibreDS (24 caractères, recommandé)</label>
					<label class="row"><input type="radio" name="tsec" value={true} bind:group={dOwnSecret} /> Saisi (secret déjà configuré sur l’équipement)</label>
					{#if dOwnSecret}
						<input class="inp mono" type="password" autocomplete="new-password" bind:value={dSecret} placeholder="8 à 128 caractères, sans espace, guillemet, \ ni $" aria-label="Secret partagé" />
					{/if}
					<span class="muted small">Il est affiché une seule fois, puis conservé chiffré pour les contrôleurs.</span>
				</fieldset>
			{/if}
			{#if dError}<div class="alert error">{dError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (dOpen = false)}>Annuler</button>
				<button type="submit" class="btnp" disabled={!dName.trim() || !dAddress.trim() || (!dEdit && dOwnSecret && dSecret.length < 8)}>{dEdit ? 'Enregistrer' : 'Ajouter'}</button>
			</div>
		</form>
	</Modal>
{/if}

{#if shown}
	<Modal title={`Secret partagé de « ${shown.device} »`} onclose={() => (shown = null)}>
		<div class="stack">
			<div class="alert warn small">Copiez-le maintenant et saisissez-le sur l’équipement : il ne sera plus affiché.</div>
			<div class="code-row">
				<code class="mono secret">{shown.secret}</code>
				<button type="button" class="btn sm" onclick={copySecret}>{copied ? 'Copié' : 'Copier'}</button>
			</div>
			<p class="muted small" style="margin: 0">Sur l’équipement : serveurs TACACS+ = les adresses des contrôleurs de domaine, port TCP 49, ce secret.</p>
			<div class="row" style="justify-content: flex-end"><button type="button" class="btnp" onclick={() => (shown = null)}>J’ai copié le secret</button></div>
		</div>
	</Modal>
{/if}

{#if rOpen}
	<Modal title={rEdit ? `Modifier « ${rEdit.name} »` : 'Nouvelle règle TACACS+'} onclose={() => (rOpen = false)}>
		<form class="stack" onsubmit={saveRule}>
			<label class="field">Nom<input class="inp" bind:value={rName} maxlength="64" placeholder="Administrateurs réseau" required /></label>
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
			</fieldset>
			<fieldset class="box">
				<legend>Équipements</legend>
				<label class="row"><input type="radio" name="tdev" value={true} bind:group={rAll} /> Tous les équipements, y compris ceux ajoutés plus tard</label>
				<label class="row"><input type="radio" name="tdev" value={false} bind:group={rAll} /> Équipements choisis</label>
				{#if !rAll}
					<div class="list">
						{#each devices as d (d.id)}
							<label class="row"><input type="checkbox" value={d.id} bind:group={rDevices} /> {d.name} <span class="muted small mono">{d.address}</span></label>
						{:else}
							<span class="muted small">Aucun équipement.</span>
						{/each}
					</div>
				{/if}
			</fieldset>
			<label class="field">
				Niveau de privilège
				<input class="inp" type="number" min="0" max="15" bind:value={rPrivilege} style="max-width: 120px" required />
				<span class="muted small">15 : administration complète (Cisco) ; 1 : consultation. Envoyé à l’ouverture de session (<code>priv-lvl</code>).</span>
			</label>
			<div class="grid2">
				<label class="field">
					Commandes autorisées
					<textarea class="inp mono" rows="5" bind:value={rAllow} placeholder={'show\nping\ntraceroute'}></textarea>
				</label>
				<label class="field">
					Commandes interdites
					<textarea class="inp mono" rows="5" bind:value={rDeny} placeholder={'show running*\nreload'}></textarea>
				</label>
			</div>
			<span class="muted small">
				Une commande par ligne ; elle couvre les commandes qui commencent par ses mots (<code>show</code> couvre <code>show version</code>).
				<code>conf*</code> couvre les mots commençant par « conf », <code>*</code> seul un mot quelconque. Les interdites l’emportent ; sans
				commande autorisée, tout est permis. Pour que chaque commande soit vérifiée, activez l’autorisation des commandes sur l’équipement.
			</span>
			<label class="row"><input type="checkbox" bind:checked={rEnabled} /> Règle active</label>
			{#if rError}<div class="alert error">{rError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (rOpen = false)}>Annuler</button>
				<button type="submit" class="btnp" disabled={!rName.trim() || rGroups.length === 0 || (!rAll && rDevices.length === 0)}>Enregistrer</button>
			</div>
		</form>
	</Modal>
{/if}

<style>
	.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; }
	.kv { display: flex; justify-content: space-between; align-items: center; gap: 10px; font-size: 14px; }
	.between { justify-content: space-between; align-items: center; }
	.pills { display: flex; flex-wrap: wrap; gap: 6px; }
	.pill { font: inherit; font-size: 13px; border: 1px solid var(--border); background: var(--surface); border-radius: 999px; padding: 5px 12px; cursor: pointer; color: var(--text); }
	.pill.on { background: var(--accent-bg); border-color: #c7d2fe; color: var(--link); font-weight: 600; }
	.box { border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; margin: 0; display: grid; gap: 6px; font-size: 13px; }
	.box legend { padding: 0 4px; font-weight: 500; }
	.list { max-height: 200px; overflow-y: auto; display: grid; gap: 4px; }
	.grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
	.off td { opacity: 0.6; }
	.bad-t { color: var(--danger); }
	.cmds { overflow-wrap: anywhere; max-width: 280px; }
	.mv { font: inherit; border: 1px solid var(--border); background: var(--surface); border-radius: 6px; width: 26px; height: 26px; cursor: pointer; }
	.mv:disabled { opacity: 0.35; cursor: default; }
	.code-row { display: flex; gap: 8px; align-items: center; }
	.code-row code { flex: 1; min-width: 0; background: #f9fafb; border: 1px solid var(--line); border-radius: 6px; padding: 8px 10px; overflow-wrap: anywhere; }
	.secret { font-size: 16px; letter-spacing: 0.04em; }
	.check { align-items: flex-start; }
</style>
