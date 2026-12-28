<script lang="ts">
	// The agents of the computers updating themselves (0.23.0): settings,
	// counts and the state of each computer.
	import { ApiError, api, type AgentUpdateSettings, type AgentUpdates, type Device } from '#lib/api.ts';
	import CurrentCode from '#lib/components/CurrentCode.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import { errorMessage, relative } from '#lib/i18n.ts';
	import { can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';

	let data = $state<AgentUpdates | null>(null);
	let devices = $state<Device[]>([]);
	let error = $state('');
	const canInstall = $derived(can('updates.install'));

	async function load() {
		try {
			const [o, d] = await Promise.all([
				api<AgentUpdates>('GET', '/agent-updates'),
				api<{ devices: Device[] }>('GET', '/devices')
			]);
			data = o;
			devices = d.devices;
			error = '';
		} catch (e) {
			error = errorMessage(e);
		}
	}
	$effect(() => {
		void load();
	});
	// While updates run, the states change every minute or so.
	$effect(() => {
		if (!data || data.settings.mode === 'off') return;
		const t = setInterval(load, 30000);
		return () => clearInterval(t);
	});

	const modeText: Record<AgentUpdateSettings['mode'], string> = {
		off: 'Désactivées',
		pilot: 'Ordinateurs pilotes seulement',
		all: 'Tous les ordinateurs'
	};
	const stateChip: Record<string, { cls: string; text: string }> = {
		sent: { cls: 'warn', text: 'Demandée' },
		running: { cls: 'warn', text: 'Installation…' },
		ok: { cls: 'ok', text: 'Terminée' },
		failed: { cls: 'bad', text: 'Échec' }
	};
	const hours = Array.from({ length: 24 }, (_, h) => h);
	const hh = (h: number) => `${String(h).padStart(2, '0')} h`;
	const windowText = (s: AgentUpdateSettings) =>
		s.window_start === null || s.window_end === null ? 'à toute heure' : `de ${hh(s.window_start)} à ${hh(s.window_end)}`;
	const platforms = (s: AgentUpdateSettings) =>
		[s.windows && 'Windows', s.linux && 'Linux'].filter(Boolean).join(' et ') || 'aucune plateforme';

	// Computers worth a line: outdated, in progress, failed or pilots.
	let showAll = $state(false);
	const rows = $derived(
		devices
			.filter((d) => showAll || d.update?.pilot || d.update?.version_state === 'outdated' || (d.update?.state && d.update.state !== 'ok'))
			.sort((a, b) => a.name.localeCompare(b.name))
	);

	// Settings, confirmed with a code.
	let edit = $state<AgentUpdateSettings | null>(null);
	let anytime = $state(true);
	let fieldErr = $state<Record<string, string>>({});
	let confirm = $state(false);
	function open() {
		if (!data) return;
		edit = { ...data.settings };
		anytime = edit.window_start === null;
		if (anytime) {
			edit.window_start = 20;
			edit.window_end = 6;
		}
		fieldErr = {};
		confirm = false;
	}
	async function save(code: string) {
		if (!edit) return;
		const body = { ...edit, current_code: code };
		if (anytime) {
			body.window_start = null;
			body.window_end = null;
		}
		try {
			data = await api<AgentUpdates>('PUT', '/agent-updates', body);
			edit = null;
			toast('Réglages enregistrés');
		} catch (err) {
			if (err instanceof ApiError && err.code === 'validation_failed') {
				fieldErr = (err.details?.fields ?? {}) as Record<string, string>;
				confirm = false;
				return;
			}
			throw err;
		}
	}
	const fieldText: Record<string, string> = {
		out_of_range: 'Valeur hors limites',
		same_hour: 'Le début et la fin doivent différer',
		required: 'Obligatoire',
		invalid: 'Valeur invalide'
	};

	async function setDevice(d: Device, body: { pilot?: boolean; retry?: boolean }) {
		try {
			await api('PUT', `/devices/${d.id}/agent-update`, body);
			toast(body.retry ? `Mise à jour de ${d.name} relancée` : body.pilot ? `${d.name} est un ordinateur pilote` : `${d.name} n’est plus pilote`);
			await load();
		} catch (e) {
			error = errorMessage(e);
		}
	}
	let detail = $state<Device | null>(null);
</script>

<div class="section-head"><h2>Agents des ordinateurs</h2></div>
{#if error}<div class="alert error">{error}</div>{/if}
{#if data}
	{@const s = data.settings}
	{@const c = data.counts}
	<section class="card pad">
		<div class="row" style="justify-content: space-between; flex-wrap: wrap; gap: 12px">
			<div>
				<div class="small">
					Les agents 0.23.0 et plus récents installent eux-mêmes la version de la console (<b>{data.version}</b>) : le MSI servi par la console
					sous Windows (empreinte vérifiée), le paquet <code>libreds-agent</code> des sources APT du serveur sous Linux.
				</div>
				<div class="small" style="margin-top: 6px">
					<span class="chip {s.mode === 'off' ? '' : 'ok'}">{modeText[s.mode]}</span>
					{#if s.mode !== 'off'}
						<span class="muted">{platforms(s)}, {windowText(s)}, {s.max_parallel} à la fois</span>
					{/if}
				</div>
				{#if !data.updatable}<div class="small muted">Console de développement : aucune mise à jour n’est demandée.</div>{/if}
				{#if s.windows && !data.installer}
					<div class="small err-text">Installateur Windows absent de la console : les ordinateurs Windows ne sont pas mis à jour.</div>
				{/if}
			</div>
			{#if canInstall}<button type="button" class="btn" onclick={open}>Modifier</button>{/if}
		</div>
		<div class="stats small">
			<span><b>{c.total ?? 0}</b> ordinateurs</span>
			<span><b>{c.current ?? 0}</b> à jour</span>
			<span><b>{c.outdated ?? 0}</b> à mettre à jour</span>
			{#if c.unsupported}<span title="Agents antérieurs à 0.23.0 : une mise à jour manuelle d’abord"><b>{c.unsupported}</b> à mettre à jour à la main</span>{/if}
			{#if (c.sent ?? 0) + (c.running ?? 0)}<span><b>{(c.sent ?? 0) + (c.running ?? 0)}</b> en cours</span>{/if}
			{#if c.failed}<span class="err-text"><b>{c.failed}</b> en échec</span>{/if}
			<span><b>{c.pilot ?? 0}</b> pilotes</span>
		</div>
	</section>

	<section class="card">
		<div class="row" style="justify-content: flex-end; padding: 8px 12px 0">
			<label class="check small"><input type="checkbox" bind:checked={showAll} /> Tous les ordinateurs</label>
		</div>
		<div style="overflow-x: auto">
			<table class="t" style="min-width: 720px">
				<thead><tr><th>Ordinateur</th><th>Agent</th><th>Mise à jour</th><th>Pilote</th><th></th></tr></thead>
				<tbody>
					{#each rows as d (d.id)}
						{@const u = d.update}
						<tr>
							<td><b>{d.name}</b> <span class="muted small">{d.facts.platform === 'windows' ? 'Windows' : 'Linux'}</span></td>
							<td class="small">
								{d.facts.agent_version || '?'}
								{#if u?.version_state === 'outdated' && !u.supported}<div class="muted">mise à jour manuelle (antérieur à 0.23.0)</div>
								{:else if u?.version_state === 'outdated'}<div class="muted">→ {data.version}</div>
								{:else if u?.version_state === 'ahead'}<div class="muted">plus récent que la console</div>{/if}
							</td>
							<td class="small">
								{#if u?.state && stateChip[u.state]}
									<span class="chip {stateChip[u.state].cls}">{stateChip[u.state].text}</span>
									{#if u.at}<span class="muted">{relative(u.at)}</span>{/if}
									{#if u.state === 'failed'}
										<div class="err-text">{u.error}{u.failures >= 3 ? ' — en attente d’une relance' : ''}</div>
									{/if}
								{:else if u?.version_state === 'current'}<span class="chip ok">À jour</span>{:else}—{/if}
							</td>
							<td>
								<input
									type="checkbox"
									aria-label={`${d.name} : ordinateur pilote`}
									checked={!!u?.pilot}
									disabled={!canInstall}
									onchange={(e) => setDevice(d, { pilot: e.currentTarget.checked })}
								/>
							</td>
							<td style="text-align: right; white-space: nowrap">
								{#if u?.state === 'failed'}
									<button type="button" class="lnk" onclick={() => (detail = d)}>Détails</button>
									{#if canInstall}<button type="button" class="btn sm" onclick={() => setDevice(d, { retry: true })}>Relancer</button>{/if}
								{/if}
							</td>
						</tr>
					{:else}
						<tr><td colspan="5" class="muted small">Tous les agents sont à jour.</td></tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>
	{#if c.unsupported}
		<p class="muted small">
			Un agent antérieur à 0.23.0 ne sait pas encore se mettre à jour : une fois, <code>sudo apt update && sudo apt upgrade</code> sur un serveur
			Linux, ou le MSI de la console sur un ordinateur Windows.
		</p>
	{/if}
{/if}

{#if edit}
	{@const e = edit}
	<Modal title="Mises à jour des agents" onclose={() => (edit = null)}>
		{#if !confirm}
			<form class="stack" onsubmit={(ev) => { ev.preventDefault(); confirm = true; }}>
				<fieldset class="stack" style="border: 0; padding: 0; margin: 0">
					<legend class="small"><b>Ordinateurs mis à jour</b></legend>
					<label class="check small"><input type="radio" bind:group={e.mode} value="off" /> Aucun (désactivées)</label>
					<label class="check small"><input type="radio" bind:group={e.mode} value="pilot" /> Les ordinateurs pilotes seulement (première vague)</label>
					<label class="check small"><input type="radio" bind:group={e.mode} value="all" /> Tous les ordinateurs</label>
				</fieldset>
				<div class="row small" style="gap: 16px">
					<label class="check"><input type="checkbox" bind:checked={e.windows} /> Windows</label>
					<label class="check"><input type="checkbox" bind:checked={e.linux} /> Linux</label>
				</div>
				<div class="stack small">
					<label class="check"><input type="checkbox" bind:checked={anytime} /> À toute heure</label>
					{#if !anytime}
						<div class="row" style="gap: 8px">
							De <select bind:value={e.window_start} aria-label="Début">{#each hours as h (h)}<option value={h}>{hh(h)}</option>{/each}</select>
							à <select bind:value={e.window_end} aria-label="Fin">{#each hours as h (h)}<option value={h}>{hh(h)}</option>{/each}</select>
							<span class="muted">(heure du serveur ; 20 h à 6 h passe minuit)</span>
						</div>
						{#if fieldErr.window_start || fieldErr.window_end}
							<div class="err-text">{fieldText[fieldErr.window_end ?? fieldErr.window_start] ?? 'Plage invalide'}</div>
						{/if}
					{/if}
				</div>
				<label class="stack small">
					Mises à jour en même temps (1 à 1000)
					<input type="number" min="1" max="1000" bind:value={e.max_parallel} style="max-width: 120px" />
					{#if fieldErr.max_parallel}<span class="err-text">{fieldText[fieldErr.max_parallel] ?? fieldErr.max_parallel}</span>{/if}
				</label>
				<p class="muted small" style="margin: 0">
					Après un échec, l’ordinateur réessaie 1 h puis 6 h plus tard ; après trois échecs, il attend « Relancer ».
				</p>
				<div class="row" style="justify-content: flex-end">
					<button type="button" class="btn" onclick={() => (edit = null)}>Annuler</button>
					<button type="submit" class="btnp">Continuer</button>
				</div>
			</form>
		{:else}
			<p class="small" style="margin: 0 0 10px">
				Les ordinateurs choisis exécuteront l’installateur donné par la console. Confirmez avec un code de votre application d’authentification (ou un
				code de secours) :
			</p>
			<CurrentCode action="Enregistrer" onsubmit={save} oncancel={() => (confirm = false)} />
		{/if}
	</Modal>
{/if}

{#if detail}
	{@const u = detail.update}
	<Modal title={`Mise à jour de l’agent de ${detail.name}`} wide onclose={() => (detail = null)}>
		<div class="stack">
			<div class="small">{u?.from || '?'} → <b>{u?.version}</b> · {u?.failures} échec{(u?.failures ?? 0) > 1 ? 's' : ''} de suite</div>
			{#if u?.error}<div class="alert error">{u.error}</div>{/if}
			{#if u?.output}
				<div>
					<b class="small">Fin du journal de l’installation</b>
					<pre class="json out">{u.output}</pre>
				</div>
			{/if}
		</div>
	</Modal>
{/if}

<style>
	.pad { padding: 14px 16px; }
	.err-text { color: var(--danger); }
	.check { display: flex; gap: 8px; align-items: center; }
	.stats { display: flex; flex-wrap: wrap; gap: 6px 18px; margin-top: 12px; }
	.out { max-height: 360px; overflow: auto; white-space: pre-wrap; font-size: 12px; }
</style>
