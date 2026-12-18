<script lang="ts">
	// Local administrator passwords (LAPS): settings, state per computer,
	// showing a password (audited, changed some hours later) and asking for
	// a new one.
	import { onMount } from 'svelte';
	import { api, type ControllerLAPS, type Device, type DeviceSettings, type LAPSSecret, type LAPSStatus } from '#lib/api.ts';
	import { formatDate, relative } from '#lib/i18n.ts';
	import { can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';
	import { dirErrorText } from '#lib/directory.ts';
	import Modal from '#lib/components/Modal.svelte';

	let devices = $state<Device[] | null>(null);
	let controllers = $state<ControllerLAPS[]>([]);
	let settings = $state<DeviceSettings | null>(null);
	let error = $state('');
	const canSecrets = $derived(can('devices.secrets'));
	// The controllers' root password: the global administrator only.
	const canControllerSecrets = $derived(can('controllers.secrets'));
	const canPolicies = $derived(can('policies.write'));

	async function load() {
		try {
			const [d, s, c] = await Promise.all([
				api<{ devices: Device[] | null }>('GET', '/devices'),
				api<DeviceSettings>('GET', '/devices/settings'),
				api<{ controllers: ControllerLAPS[] | null }>('GET', '/controllers/laps')
			]);
			devices = d.devices ?? [];
			settings = s;
			controllers = c.controllers ?? [];
			error = '';
		} catch (err) {
			error = dirErrorText(err);
		}
	}
	// Refreshed every 30 s, every 5 s while an agent has a change to report.
	const waiting = $derived(
		[...(devices ?? []), ...controllers].some((d) => d.laps.enabled && d.laps.supported && !d.laps.error && (d.laps.pending || !d.laps.set_at))
	);
	onMount(() => {
		let timer: ReturnType<typeof setTimeout>;
		let stopped = false;
		const tick = async () => {
			await load();
			if (!stopped) timer = setTimeout(tick, waiting ? 5000 : 30000);
		};
		tick();
		return () => {
			stopped = true;
			clearTimeout(timer);
		};
	});

	// ------------------------------------------------------- settings
	let maxAge = $state(30);
	let afterRead = $state(8);
	$effect(() => {
		if (settings) {
			maxAge = settings.laps_max_age_days;
			afterRead = settings.laps_after_read_hours;
		}
	});
	async function save(patch: Partial<DeviceSettings>, done: string) {
		try {
			settings = await api<DeviceSettings>('PUT', '/devices/settings', patch);
			toast(done);
		} catch (err) {
			error = dirErrorText(err);
			await load();
		}
	}
	const readOptions = [
		[0, 'jamais'],
		[1, 'après 1 heure'],
		[2, 'après 2 heures'],
		[4, 'après 4 heures'],
		[8, 'après 8 heures'],
		[24, 'après 24 heures'],
		[72, 'après 3 jours']
	] as const;

	// ------------------------------------------------------- state
	const reasons: Record<string, string> = {
		initial: 'premier mot de passe',
		age: 'durée de validité atteinte',
		read: 'affiché dans la console',
		manual: 'demandé dans la console'
	};
	function lapsState(l: LAPSStatus, controller = false): [string, string, string] {
		if (!l.enabled) return ['Non géré', '', 'Activez la gestion pour ce type de machine dans les réglages ci-dessus.'];
		if (!l.supported)
			return controller
				? ['Compagnon à mettre à jour', 'warn', 'Le compagnon libreds-dc de ce contrôleur est antérieur à la version 0.5.2 : mettez-le à jour (apt).']
				: ['Agent à mettre à jour', 'warn', 'L’agent de cet ordinateur est antérieur à la version 0.5.0 : mettez-le à jour.'];
		if (l.error) return ['Erreur', 'bad', l.error];
		if (l.pending) return ['Changement en cours', 'warn', `Demandé ${relative(l.requested_at)} (${reasons[l.pending_reason ?? ''] ?? ''}) : appliqué à la prochaine synchronisation de l’agent.`];
		if (!l.set_at) return ['En attente de l’agent', 'warn', 'Le premier mot de passe est demandé à la prochaine synchronisation de l’agent (une minute au plus).'];
		return ['Géré', 'ok', 'Le mot de passe est connu de LibreDS et changé automatiquement.'];
	}
	const isWindows = (d: Device) => d.facts.platform === 'windows';
	const shown = $derived((devices ?? []).filter((d) => d.laps.enabled || d.laps.set_at));
	const hidden = $derived((devices?.length ?? 0) - shown.length);

	// ------------------------------------------------------- reveal
	// A machine whose password is managed: a computer or a controller.
	type Target = { path: string; name: string; laps: LAPSStatus };
	const ofDevice = (d: Device): Target => ({ path: `/devices/${d.id}`, name: d.dns_host_name || d.name, laps: d.laps });
	const ofController = (c: ControllerLAPS): Target => ({ path: `/controllers/${c.id}`, name: c.hostname, laps: c.laps });
	let secret = $state<{ name: string; s: LAPSSecret } | null>(null);
	let visible = $state(false);
	let showPrevious = $state(false);
	let copied = $state('');
	async function reveal(d: Target) {
		try {
			secret = { name: d.name, s: await api<LAPSSecret>('POST', `${d.path}/laps/reveal`) };
			visible = false;
			showPrevious = false;
			copied = '';
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}
	function closeSecret() {
		secret = null;
		copied = '';
	}
	async function copy(what: string, text: string) {
		await navigator.clipboard.writeText(text);
		copied = what;
	}
	async function rotate(d: Target) {
		if (!window.confirm(`Demander un nouveau mot de passe pour ${d.laps.account || 'l’administrateur local'} sur ${d.name} ? Le mot de passe actuel cesse de fonctionner dès qu’il est changé sur la machine (une minute au plus).`))
			return;
		try {
			await api<LAPSStatus>('POST', `${d.path}/laps/rotate`);
			toast(`Nouveau mot de passe demandé pour ${d.name}`);
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}
</script>

<svelte:head><title>Administrateurs locaux — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<div class="muted small">Appareils / Administrateurs locaux</div>
		<h1>Administrateurs locaux (LAPS)</h1>
		<p>
			L’agent donne au compte <b>Administrateur</b> intégré de chaque ordinateur Windows, et à <b>root</b> sur les serveurs Linux, un mot de passe
			aléatoire propre à la machine, conservé chiffré par LibreDS et changé régulièrement. Il sert quand le domaine est injoignable ; chaque
			affichage est tracé dans le <a href="/audit">journal d’audit</a>.
		</p>
	</div>
</div>

{#if error}<div class="alert error" style="margin-bottom: 12px">{error}</div>{/if}

{#if settings}
	<section class="card pad stack" style="margin-bottom: 16px">
		<h2>Réglages</h2>
		<label class="row check">
			<input type="checkbox" checked={settings.laps_windows} disabled={!canPolicies}
				onchange={(e) => save({ laps_windows: e.currentTarget.checked }, e.currentTarget.checked ? 'Mot de passe de l’Administrateur intégré géré sur Windows' : 'Gestion arrêtée sur Windows')} />
			<span><b>Ordinateurs Windows</b> — compte Administrateur intégré (quel que soit son nom), activé s’il était désactivé</span>
		</label>
		<label class="row check">
			<input type="checkbox" checked={settings.laps_linux} disabled={!canPolicies}
				onchange={(e) => save({ laps_linux: e.currentTarget.checked }, e.currentTarget.checked ? 'Mot de passe root géré sur les serveurs Linux' : 'Gestion arrêtée sur Linux')} />
			<span><b>Serveurs Linux</b> — compte root (la connexion SSH de root reste celle de la configuration du serveur)</span>
		</label>
		<label class="row check">
			<input type="checkbox" checked={settings.laps_controllers} disabled={!canPolicies}
				onchange={(e) => save({ laps_controllers: e.currentTarget.checked }, e.currentTarget.checked ? 'Mot de passe root géré sur les contrôleurs' : 'Gestion arrêtée sur les contrôleurs')} />
			<span><b>Contrôleurs de domaine</b> — compte root de la machine, changé par le compagnon libreds-dc (0.5.2 ou plus récent)</span>
		</label>
		<div class="row" style="gap: 16px; flex-wrap: wrap; align-items: flex-end">
			<label class="field" style="width: 200px">
				Changement tous les (jours)
				<input class="inp" type="number" min="1" max="365" bind:value={maxAge} disabled={!canPolicies}
					onchange={() => maxAge !== settings?.laps_max_age_days && save({ laps_max_age_days: maxAge }, `Mot de passe changé tous les ${maxAge} jours`)} />
			</label>
			<label class="field" style="width: 240px">
				Changement après affichage
				<select class="inp" bind:value={afterRead} disabled={!canPolicies}
					onchange={() => save({ laps_after_read_hours: afterRead }, afterRead ? 'Mot de passe changé après chaque affichage' : 'Plus de changement après affichage')}>
					{#each readOptions as [v, label] (v)}<option value={v}>{label}</option>{/each}
				</select>
			</label>
		</div>
		<p class="muted small" style="margin: 0">
			Arrêter la gestion ne change pas le mot de passe : le dernier reste affichable ici. L’agent 0.5.0 ou plus récent est nécessaire.
		</p>
	</section>
{/if}

{#if devices}
	<section class="card">
		<div class="row" style="justify-content: space-between; padding: 14px 20px">
			<h2>{shown.length} ordinateur{shown.length > 1 ? 's' : ''}</h2>
			{#if hidden}<span class="muted small">{hidden} ordinateur{hidden > 1 ? 's' : ''} non géré{hidden > 1 ? 's' : ''}</span>{/if}
		</div>
		<div style="overflow-x: auto">
			<table class="t" style="min-width: 760px">
				<thead>
					<tr><th>Ordinateur</th><th>Compte</th><th>Changé</th><th>Prochain changement</th><th>État</th>{#if canSecrets}<th></th>{/if}</tr>
				</thead>
				<tbody>
					{#each shown as d (d.id)}
						{@const [label, cls, help] = lapsState(d.laps)}
						<tr>
							<td><b class="mono nowrap">{d.dns_host_name || d.name}</b><div class="muted small"><span class="chip">{isWindows(d) ? 'Windows' : 'Linux'}</span> agent {d.facts.agent_version || '?'}</div></td>
							<td class="mono small">{d.laps.account || '—'}</td>
							<td class="small">{d.laps.set_at ? formatDate(d.laps.set_at) : '—'}{#if d.laps.revealed_at}<div class="muted">affiché {relative(d.laps.revealed_at)} par {d.laps.revealed_by}</div>{/if}</td>
							<td class="small">{d.laps.next_change ? formatDate(d.laps.next_change) : '—'}</td>
							<td><span class="chip {cls}" title={help}>{label}</span>{#if cls === 'bad'}<div class="small bad-t err">{d.laps.error}</div>{/if}</td>
							{#if canSecrets}
								<td style="text-align: right" class="nowrap">
									{#if d.laps.set_at}<button type="button" class="btn sm" onclick={() => reveal(ofDevice(d))}>Afficher</button>{/if}
									{#if d.laps.enabled && d.laps.supported}<button type="button" class="lnk" onclick={() => rotate(ofDevice(d))}>Renouveler</button>{/if}
								</td>
							{/if}
						</tr>
					{:else}
						<tr><td colspan="6" class="muted small">Aucun ordinateur géré : activez la gestion ci-dessus ; chaque agent transmet son mot de passe à sa synchronisation suivante.</td></tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>
{/if}

{#if settings?.laps_controllers || controllers.some((c) => c.laps.set_at)}
	<section class="card" style="margin-top: 16px">
		<div style="padding: 14px 20px">
			<h2>Contrôleurs de domaine</h2>
			<p class="muted small" style="margin: 6px 0 0">
				Les mots de passe sont conservés par la console du contrôleur principal : celui du <b>principal</b> est illisible quand ce contrôleur est en
				panne. Gardez pour lui un autre accès de secours (console de l’hyperviseur, mot de passe au coffre). Le compte Administrator du domaine
				n’est pas géré ici.
			</p>
		</div>
		<div style="overflow-x: auto">
			<table class="t" style="min-width: 760px">
				<thead>
					<tr><th>Contrôleur</th><th>Compte</th><th>Changé</th><th>Prochain changement</th><th>État</th>{#if canControllerSecrets}<th></th>{/if}</tr>
				</thead>
				<tbody>
					{#each controllers as c (c.id)}
						{@const [label, cls, help] = lapsState(c.laps, true)}
						<tr>
							<td><b class="mono nowrap">{c.hostname}</b><div class="muted small"><span class="chip">{c.role === 'primary' ? 'Principal' : 'Réplica'}</span></div></td>
							<td class="mono small">{c.laps.account || '—'}</td>
							<td class="small">{c.laps.set_at ? formatDate(c.laps.set_at) : '—'}{#if c.laps.revealed_at}<div class="muted">affiché {relative(c.laps.revealed_at)} par {c.laps.revealed_by}</div>{/if}</td>
							<td class="small">{c.laps.next_change ? formatDate(c.laps.next_change) : '—'}</td>
							<td><span class="chip {cls}" title={help}>{label}</span>{#if cls === 'bad'}<div class="small bad-t err">{c.laps.error}</div>{/if}</td>
							{#if canControllerSecrets}
								<td style="text-align: right" class="nowrap">
									{#if c.laps.set_at}<button type="button" class="btn sm" onclick={() => reveal(ofController(c))}>Afficher</button>{/if}
									{#if c.laps.enabled && c.laps.supported}<button type="button" class="lnk" onclick={() => rotate(ofController(c))}>Renouveler</button>{/if}
								</td>
							{/if}
						</tr>
					{:else}
						<tr><td colspan="6" class="muted small">Aucun contrôleur de domaine.</td></tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>
{/if}

{#if secret}
	{@const s = secret.s}
	<Modal title="{s.account} sur {secret.name}" onclose={closeSecret}>
		<div class="stack">
			<div class="pw-row">
				<input class="inp mono pw" readonly value={visible ? s.password : '•'.repeat(s.password.length)} aria-label="Mot de passe" />
				<button type="button" class="btn" onclick={() => (visible = !visible)}>{visible ? 'Masquer' : 'Afficher'}</button>
				<button type="button" class="btnp" onclick={() => copy('pw', s.password)}>{copied === 'pw' ? 'Copié' : 'Copier'}</button>
			</div>
			<p class="muted small" style="margin: 0">
				Défini le {formatDate(s.set_at)}.
				{#if s.changes_at}Il sera changé vers le <b>{formatDate(s.changes_at)}</b>, parce qu’il a été affiché.{/if}
				Cet affichage est enregistré dans le journal d’audit.
			</p>
			{#if s.previous}
				{#if showPrevious}
					<div class="pw-row">
						<input class="inp mono pw" readonly value={s.previous.password} aria-label="Mot de passe précédent" />
						<button type="button" class="btn" onclick={() => copy('prev', s.previous?.password ?? '')}>{copied === 'prev' ? 'Copié' : 'Copier'}</button>
					</div>
					<p class="muted small" style="margin: 0">Mot de passe précédent, défini le {formatDate(s.previous.set_at)} : pour une machine restaurée depuis une sauvegarde antérieure.</p>
				{:else}
					<div><button type="button" class="lnk" onclick={() => (showPrevious = true)}>Mot de passe précédent</button></div>
				{/if}
			{/if}
			<div class="row" style="justify-content: flex-end"><button type="button" class="btn" onclick={closeSecret}>Fermer</button></div>
		</div>
	</Modal>
{/if}

<style>
	.check { align-items: flex-start; gap: 10px; flex-wrap: nowrap; }
	.pw-row { display: flex; gap: 8px; }
	.pw { flex: 1; font-size: 16px; letter-spacing: 0.04em; }
	.err { max-width: 280px; overflow-wrap: anywhere; margin-top: 4px; }
	.bad-t { color: var(--danger); }
	.nowrap { white-space: nowrap; }
</style>
