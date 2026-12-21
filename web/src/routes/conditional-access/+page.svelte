<script lang="ts">
	import { onMount } from 'svelte';
	import { api, appAccount, type CAAction, type CACondition, type CANetwork, type CARule, type CAState, type DirGroup, type SSOClient } from '#lib/api.ts';
	import { can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';
	import { dirErrorText } from '#lib/directory.ts';
	import { caActions, caActionsShort, caConditions, caConditionsShort, caStates } from '#lib/i18n.ts';
	import Modal from '#lib/components/Modal.svelte';

	let tab = $state<'rules' | 'networks'>('rules');
	let rules = $state<CARule[] | null>(null);
	let networks = $state<CANetwork[]>([]);
	let groups = $state<DirGroup[]>([]);
	let apps = $state<SSOClient[]>([]);
	let error = $state('');
	const canWrite = $derived(can('policies.write'));

	async function load() {
		error = '';
		try {
			const [r, g, c] = await Promise.all([
				api<{ rules: CARule[] | null; networks: CANetwork[] | null }>('GET', '/policies/conditional-access'),
				api<{ groups: DirGroup[] | null }>('GET', '/groups').catch(() => ({ groups: [] })),
				api<{ clients: SSOClient[] | null }>('GET', '/sso/clients').catch(() => ({ clients: [] }))
			]);
			rules = r.rules ?? [];
			networks = r.networks ?? [];
			groups = (g.groups ?? []).filter((x) => x.type === 'security').sort((a, b) => a.name.localeCompare(b.name, 'fr'));
			apps = (c.clients ?? []).filter((x) => x.kind !== 'service').sort((a, b) => a.name.localeCompare(b.name, 'fr'));
		} catch (err) {
			error = dirErrorText(err);
		}
	}
	onMount(load);

	const groupName = (id: string) => groups.find((g) => g.id.toLowerCase() === id)?.name ?? id;
	const appName = (id: string) => (id === appAccount ? 'Mon espace' : (apps.find((a) => a.id === id)?.name ?? id));
	const networkName = (id: string) => networks.find((n) => n.id === id)?.name ?? id;
	const usersText = (r: CARule) => (r.include_groups.length ? r.include_groups.map(groupName).join(', ') : 'Tous les utilisateurs');
	const targetsText = (r: CARule) => (r.apps.length ? r.apps.map(appName).join(', ') : 'Toutes les applications et Mon espace');
	const usedBy = (n: CANetwork) => (rules ?? []).filter((r) => r.networks.includes(n.id));
	const reporting = $derived((rules ?? []).filter((r) => r.state === 'report'));

	// ------------------------------------------------------- rules
	let open = $state(false);
	let edit = $state<CARule | null>(null);
	let fName = $state('');
	let fDescription = $state('');
	let fAllUsers = $state(true);
	let fInclude = $state<string[]>([]);
	let fExclude = $state<string[]>([]);
	let fAllApps = $state(true);
	let fApps = $state<string[]>([]);
	let fCondition = $state<CACondition>('outside_networks');
	let fNetworks = $state<string[]>([]);
	let fAction = $state<CAAction>('mfa');
	let fState = $state<CAState>('report');
	let fError = $state('');
	let gQuery = $state('');
	let busy = $state(false);

	function openEditor(r: CARule | null) {
		edit = r;
		fName = r?.name ?? '';
		fDescription = r?.description ?? '';
		fAllUsers = !r || r.include_groups.length === 0;
		fInclude = r ? [...r.include_groups] : [];
		fExclude = r ? [...r.exclude_groups] : [];
		fAllApps = !r || r.apps.length === 0;
		fApps = r ? [...r.apps] : [];
		fCondition = r?.condition ?? (networks.length ? 'outside_networks' : 'new_ip');
		fNetworks = r ? [...r.networks] : [];
		fAction = r?.action ?? 'mfa';
		fState = r?.state ?? 'report';
		fError = '';
		gQuery = '';
		open = true;
	}
	const shownGroups = $derived.by(() => {
		const q = gQuery.trim().toLowerCase();
		const pick = (g: DirGroup) => fInclude.includes(g.id.toLowerCase()) || fExclude.includes(g.id.toLowerCase());
		return q ? groups.filter((g) => g.name.toLowerCase().includes(q) || pick(g)) : groups;
	});
	const cols = $derived(fAllUsers ? '1fr 64px' : '1fr 64px 64px');
	const needsNetworks = $derived(fCondition === 'outside_networks' || fCondition === 'inside_networks');
	// A rule that would refuse everyone everywhere, applied at once.
	const lockout = $derived(fState === 'on' && fAction === 'block' && fCondition === 'always' && fAllUsers && fExclude.length === 0);
	const valid = $derived(fName.trim() !== '' && (fAllUsers || fInclude.length > 0) && (fAllApps || fApps.length > 0) && (!needsNetworks || fNetworks.length > 0));

	function toggleGroup(list: 'include' | 'exclude', id: string, on: boolean) {
		id = id.toLowerCase();
		if (list === 'include') {
			fInclude = on ? [...fInclude, id] : fInclude.filter((x) => x !== id);
			if (on) fExclude = fExclude.filter((x) => x !== id);
		} else {
			fExclude = on ? [...fExclude, id] : fExclude.filter((x) => x !== id);
			if (on) fInclude = fInclude.filter((x) => x !== id);
		}
	}

	async function save(e: SubmitEvent) {
		e.preventDefault();
		fError = '';
		if (lockout && !window.confirm('Cette règle bloque toutes les connexions SSO de tous les utilisateurs. Continuer ?')) return;
		const body = {
			name: fName.trim(),
			description: fDescription.trim(),
			state: fState,
			include_groups: fAllUsers ? [] : fInclude,
			exclude_groups: fExclude,
			apps: fAllApps ? [] : fApps,
			condition: fCondition,
			networks: needsNetworks ? fNetworks : [],
			action: fAction
		};
		busy = true;
		try {
			if (edit) await api('PATCH', `/policies/conditional-access/rules/${edit.id}`, body);
			else await api('POST', '/policies/conditional-access/rules', body);
			toast(`Règle « ${body.name} » enregistrée`);
			open = false;
			await load();
		} catch (err) {
			fError = dirErrorText(err);
		} finally {
			busy = false;
		}
	}
	async function setState(r: CARule, state: CAState) {
		try {
			await api('PATCH', `/policies/conditional-access/rules/${r.id}`, { state });
			toast(`Règle « ${r.name} » : ${caStates[state].label.toLowerCase()}`);
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}
	async function removeRule(r: CARule) {
		if (!window.confirm(`Supprimer la règle « ${r.name} » ?`)) return;
		try {
			await api('DELETE', `/policies/conditional-access/rules/${r.id}`);
			toast(`Règle « ${r.name} » supprimée`);
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}

	// ------------------------------------------------------- networks
	let nOpen = $state(false);
	let nEdit = $state<CANetwork | null>(null);
	let nName = $state('');
	let nDescription = $state('');
	let nRanges = $state('');
	let nError = $state('');
	const rangeList = $derived(
		nRanges
			.split(/[\s,;]+/)
			.map((x) => x.trim())
			.filter(Boolean)
	);

	function openNetwork(n: CANetwork | null) {
		nEdit = n;
		nName = n?.name ?? '';
		nDescription = n?.description ?? '';
		nRanges = n ? n.cidrs.join('\n') : '';
		nError = '';
		nOpen = true;
	}
	async function saveNetwork(e: SubmitEvent) {
		e.preventDefault();
		nError = '';
		const body = { name: nName.trim(), description: nDescription.trim(), cidrs: rangeList };
		busy = true;
		try {
			if (nEdit) await api('PATCH', `/policies/conditional-access/networks/${nEdit.id}`, body);
			else await api('POST', '/policies/conditional-access/networks', body);
			toast(`Réseau « ${body.name} » enregistré`);
			nOpen = false;
			await load();
		} catch (err) {
			nError = dirErrorText(err, { cidrs: rangeList });
		} finally {
			busy = false;
		}
	}
	async function removeNetwork(n: CANetwork) {
		if (!window.confirm(`Supprimer le réseau « ${n.name} » ?`)) return;
		try {
			await api('DELETE', `/policies/conditional-access/networks/${n.id}`);
			toast(`Réseau « ${n.name} » supprimé`);
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}
</script>

<svelte:head><title>Accès conditionnel — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<div class="muted small">Politiques / Accès conditionnel</div>
		<h1>Accès conditionnel</h1>
		<p>
			Règles évaluées par LibreDS à chaque connexion SSO (Mon espace et applications), après le mot de passe : selon le réseau, l’adresse ou l’appareil,
			exiger la double authentification, une carte à puce, ou bloquer. Le mode « rapport » journalise sans bloquer. La console d’administration n’est pas
			concernée : elle exige toujours sa propre double authentification.
		</p>
	</div>
	{#if canWrite}
		<div class="row" style="gap: 8px">
			{#if tab === 'networks'}
				<button type="button" class="btnp" onclick={() => openNetwork(null)}>+ Nouveau réseau</button>
			{:else}
				<button type="button" class="btnp" onclick={() => openEditor(null)}>+ Nouvelle règle</button>
			{/if}
		</div>
	{/if}
</div>

{#if error}<div class="alert error" style="margin-bottom: 12px">{error}</div>{/if}

<div class="pills" role="tablist" style="margin: 0 0 12px">
	<button type="button" role="tab" aria-selected={tab === 'rules'} class="pill" class:on={tab === 'rules'} onclick={() => (tab = 'rules')}>
		Règles{rules ? ` · ${rules.length}` : ''}
	</button>
	<button type="button" role="tab" aria-selected={tab === 'networks'} class="pill" class:on={tab === 'networks'} onclick={() => (tab = 'networks')}>
		Réseaux nommés · {networks.length}
	</button>
</div>

{#if tab === 'rules' && rules}
	{#if reporting.length}
		<div class="alert warn" style="margin-bottom: 12px">
			{reporting.length === 1 ? '1 règle est en mode rapport : elle n’applique rien. Vérifiez son' : `${reporting.length} règles sont en mode rapport : elles n’appliquent rien. Vérifiez leur`}
			effet dans le <a href="/sign-ins">journal des connexions</a> (colonne « Accès conditionnel ») avant de {reporting.length === 1 ? 'l’activer' : 'les activer'}.
		</div>
	{/if}
	<section class="card">
		<div style="overflow-x: auto">
			<table class="t" style="min-width: 860px">
				<thead>
					<tr><th>Règle</th><th>Utilisateurs</th><th>Cibles</th><th>Condition</th><th>Action</th><th>État</th>{#if canWrite}<th></th>{/if}</tr>
				</thead>
				<tbody>
					{#each rules as r (r.id)}
						<tr class:off={r.state === 'off'}>
							<td><b>{r.name}</b>{#if r.description}<div class="muted small">{r.description}</div>{/if}</td>
							<td class="small">
								{usersText(r)}
								{#if r.exclude_groups.length}<div class="muted">sauf {r.exclude_groups.map(groupName).join(', ')}</div>{/if}
							</td>
							<td class="small">{targetsText(r)}</td>
							<td class="small">
								{caConditionsShort[r.condition] ?? r.condition}
								{#if r.networks.length}<div class="muted">{r.networks.map(networkName).join(', ')}</div>{/if}
							</td>
							<td><span class="chip {r.action === 'block' ? 'bad' : ''}">{caActionsShort[r.action] ?? r.action}</span></td>
							<td>
								{#if canWrite}
									<select
										class="inp state {caStates[r.state]?.chip ?? ''}"
										aria-label="État de « {r.name} »"
										value={r.state}
										onchange={(e) => setState(r, e.currentTarget.value as CAState)}
									>
										{#each Object.entries(caStates) as [k, s] (k)}<option value={k}>{s.label}</option>{/each}
									</select>
								{:else}
									<span class="chip {caStates[r.state]?.chip ?? ''}">{caStates[r.state]?.label ?? r.state}</span>
								{/if}
							</td>
							{#if canWrite}
								<td style="text-align: right; white-space: nowrap">
									<button type="button" class="lnk" onclick={() => openEditor(r)}>Modifier</button> ·
									<button type="button" class="lnk bad-t" onclick={() => removeRule(r)}>Supprimer</button>
								</td>
							{/if}
						</tr>
					{:else}
						<tr><td colspan="7" class="muted small">Aucune règle : le mot de passe, et la double authentification si elle est exigée, suffisent.</td></tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>
	<p class="muted small" style="margin-top: 12px">
		Un blocage l’emporte, puis la carte à puce, puis la double authentification. Une session déjà ouverte n’est pas réévaluée pour Mon espace ; chaque
		connexion à une application l’est. Excluez un groupe d’urgence de vos règles de blocage pour garder un accès en cas d’erreur.
	</p>
{:else if tab === 'networks'}
	<section class="card">
		<div style="overflow-x: auto">
			<table class="t" style="min-width: 640px">
				<thead><tr><th>Réseau</th><th>Plages d’adresses</th><th>Utilisé par</th>{#if canWrite}<th></th>{/if}</tr></thead>
				<tbody>
					{#each networks as n (n.id)}
						{@const used = usedBy(n)}
						<tr>
							<td><b>{n.name}</b>{#if n.description}<div class="muted small">{n.description}</div>{/if}</td>
							<td class="mono small">{n.cidrs.join(', ')}</td>
							<td class="small">{used.length ? used.map((r) => r.name).join(', ') : '—'}</td>
							{#if canWrite}
								<td style="text-align: right; white-space: nowrap">
									<button type="button" class="lnk" onclick={() => openNetwork(n)}>Modifier</button> ·
									<button type="button" class="lnk bad-t" disabled={used.length > 0} title={used.length ? 'Utilisé par une règle' : ''} onclick={() => removeNetwork(n)}
										>Supprimer</button
									>
								</td>
							{/if}
						</tr>
					{:else}
						<tr><td colspan="4" class="muted small">Aucun réseau nommé : déclarez les adresses de vos sites (sortie Internet, VPN) pour les utiliser dans une règle.</td></tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>
	<p class="muted small" style="margin-top: 12px">
		L’adresse testée est celle que voit la console (derrière un proxy, celle qu’il transmet). Pour des connexions venant d’Internet, déclarez les adresses
		publiques de vos sites ; pour un VPN, la plage qu’il attribue.
	</p>
{/if}

{#if open}
	<Modal title={edit ? `Modifier « ${edit.name} »` : 'Nouvelle règle d’accès conditionnel'} wide onclose={() => (open = false)}>
		<form class="stack" onsubmit={save}>
			<div class="two">
				<label class="field">Nom<input class="inp" bind:value={fName} maxlength="80" placeholder="Double authentification hors du siège" required /></label>
				<label class="field">Description<input class="inp" bind:value={fDescription} maxlength="500" /></label>
			</div>
			<fieldset class="box">
				<legend>Utilisateurs</legend>
				<div class="row" style="gap: 16px; flex-wrap: wrap">
					<label class="row"><input type="radio" name="users" value={true} bind:group={fAllUsers} /> Tous les utilisateurs</label>
					<label class="row"><input type="radio" name="users" value={false} bind:group={fAllUsers} /> Membres de groupes choisis</label>
				</div>
				<input class="inp" type="search" placeholder="Rechercher un groupe…" aria-label="Rechercher un groupe" bind:value={gQuery} />
				<div class="list">
					<div class="ghead muted small" style:grid-template-columns={cols}><span>Groupe</span>{#if !fAllUsers}<span>Concerné</span>{/if}<span>Exclu</span></div>
					{#each shownGroups as g (g.id)}
						{@const id = g.id.toLowerCase()}
						<div class="grow" style:grid-template-columns={cols}>
							<span>{g.name}{#if g.description}<span class="muted small">&nbsp;— {g.description}</span>{/if}</span>
							{#if !fAllUsers}
								<input type="checkbox" aria-label="Concerné : {g.name}" checked={fInclude.includes(id)} onchange={(e) => toggleGroup('include', id, e.currentTarget.checked)} />
							{/if}
							<input type="checkbox" aria-label="Exclu : {g.name}" checked={fExclude.includes(id)} onchange={(e) => toggleGroup('exclude', id, e.currentTarget.checked)} />
						</div>
					{:else}
						<span class="muted small">Aucun groupe de sécurité.</span>
					{/each}
				</div>
				<p class="muted small" style="margin: 0">Groupes imbriqués compris. Les membres d’un groupe exclu ne sont jamais concernés (comptes d’urgence).</p>
			</fieldset>
			<fieldset class="box">
				<legend>Cibles</legend>
				<div class="row" style="gap: 16px; flex-wrap: wrap">
					<label class="row"><input type="radio" name="apps" value={true} bind:group={fAllApps} /> Toutes les applications et Mon espace</label>
					<label class="row"><input type="radio" name="apps" value={false} bind:group={fAllApps} /> Cibles choisies</label>
				</div>
				{#if !fAllApps}
					<div class="list">
						<label class="row"><input type="checkbox" value={appAccount} bind:group={fApps} /> <b>Mon espace</b><span class="muted small">&nbsp;— toute session SSO</span></label>
						{#each apps as a (a.id)}
							<label class="row"><input type="checkbox" value={a.id} bind:group={fApps} /> {a.name}<span class="muted small mono"> {a.id}</span></label>
						{/each}
					</div>
					<p class="muted small" style="margin: 0">Mon espace s’ouvre à chaque connexion SSO, même pour aller vers une application : une règle sur Mon espace s’applique donc à toutes.</p>
				{/if}
			</fieldset>
			<div class="two">
				<label class="field"
					>Condition
					<select class="inp" bind:value={fCondition}>
						{#each Object.entries(caConditions) as [k, label] (k)}<option value={k}>{label}</option>{/each}
					</select>
				</label>
				<label class="field"
					>Action
					<select class="inp" bind:value={fAction}>
						{#each Object.entries(caActions) as [k, label] (k)}<option value={k}>{label}</option>{/each}
					</select>
				</label>
			</div>
			{#if needsNetworks}
				<fieldset class="box">
					<legend>Réseaux nommés</legend>
					{#each networks as n (n.id)}
						<label class="row"><input type="checkbox" value={n.id} bind:group={fNetworks} /> {n.name}<span class="muted small mono"> {n.cidrs.join(', ')}</span></label>
					{:else}
						<span class="muted small">Aucun réseau nommé : créez-en un dans l’onglet « Réseaux nommés ».</span>
					{/each}
				</fieldset>
			{/if}
			<p class="muted small" style="margin: 0">
				{#if fCondition === 'new_ip'}Adresse jamais utilisée par une connexion SSO réussie du compte pendant les 30 jours précédents (même /64 en IPv6).{/if}
				{#if fCondition === 'not_domain_device'}Connexion sans le ticket Kerberos d’un ordinateur du domaine (« Utiliser la session de cet ordinateur »).{/if}
				{#if fAction === 'mfa'}Code de l’application d’authentification, code de secours ou carte à puce ; un compte sans application la configure.{/if}
				{#if fAction === 'smartcard'}Connexion par carte à puce ou clé PIV (pas un fichier .p12).{/if}
			</p>
			<fieldset class="box">
				<legend>État</legend>
				<label class="row"><input type="radio" name="state" value="report" bind:group={fState} /> Rapport seul : journalise ce que la règle aurait fait</label>
				<label class="row"><input type="radio" name="state" value="on" bind:group={fState} /> Activée</label>
				<label class="row"><input type="radio" name="state" value="off" bind:group={fState} /> Désactivée</label>
			</fieldset>
			{#if lockout}<div class="alert warn">Cette règle bloquerait toutes les connexions SSO : excluez au moins un groupe d’urgence.</div>{/if}
			{#if fError}<div class="alert error">{fError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (open = false)}>Annuler</button>
				<button type="submit" class="btnp" disabled={!valid || busy}>Enregistrer</button>
			</div>
		</form>
	</Modal>
{/if}

{#if nOpen}
	<Modal title={nEdit ? `Modifier « ${nEdit.name} »` : 'Nouveau réseau nommé'} onclose={() => (nOpen = false)}>
		<form class="stack" onsubmit={saveNetwork}>
			<label class="field">Nom<input class="inp" bind:value={nName} maxlength="80" placeholder="Siège" required /></label>
			<label class="field">Description<input class="inp" bind:value={nDescription} maxlength="500" /></label>
			<label class="field"
				>Plages d’adresses (une par ligne)
				<textarea class="inp mono" rows="5" bind:value={nRanges} placeholder={'203.0.113.0/24\n198.51.100.7\n2001:db8:10::/48'}></textarea>
			</label>
			<p class="muted small" style="margin: 0">Blocs CIDR ou adresses seules, IPv4 et IPv6 ; 100 au plus.</p>
			{#if nError}<div class="alert error">{nError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (nOpen = false)}>Annuler</button>
				<button type="submit" class="btnp" disabled={!nName.trim() || rangeList.length === 0 || busy}>Enregistrer</button>
			</div>
		</form>
	</Modal>
{/if}

<style>
	.pills { display: flex; flex-wrap: wrap; gap: 6px; }
	.pill { font: inherit; font-size: 13px; border: 1px solid var(--border); background: var(--surface); border-radius: 999px; padding: 5px 12px; cursor: pointer; color: var(--text); }
	.pill.on { background: var(--accent-bg); border-color: #c7d2fe; color: var(--link); font-weight: 600; }
	.box { border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; margin: 0; display: grid; gap: 8px; font-size: 13px; min-width: 0; }
	.box legend { padding: 0 4px; font-weight: 500; }
	.list { max-height: 220px; overflow-y: auto; display: grid; gap: 4px; }
	.ghead, .grow { display: grid; align-items: center; gap: 8px; }
	.ghead span:not(:first-child), .grow input { justify-self: center; }
	.two { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
	.off td { opacity: 0.6; }
	.off td:nth-last-child(-n + 2) { opacity: 1; }
	select.state { width: auto; padding: 4px 8px; font-size: 13px; }
	select.state.ok { color: var(--ok); }
	select.state.warn { color: var(--warn); }
	.bad-t { color: var(--danger); }
	@media (max-width: 760px) {
		.two { grid-template-columns: 1fr; }
	}
</style>
