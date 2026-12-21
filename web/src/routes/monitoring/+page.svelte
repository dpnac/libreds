<script lang="ts">
	import { page } from '$app/state';
	import { ApiError, api, type GELFSettings, type GELFStream, type HealthAlert, type SystemInfo, type Task } from '#lib/api.ts';
	import Modal from '#lib/components/Modal.svelte';
	import { alertDomains, alertSeverities, alertText, errorMessage, formatDate, gelfErrors, gelfStreams } from '#lib/i18n.ts';
	import { can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';

	let sys = $state<SystemInfo | null>(null);
	let tasks = $state<Task[]>([]);
	// "Tâches en échec" of the overview opens this page filtered.
	let status = $state(page.url.searchParams.get('status') ?? '');
	let error = $state('');
	let reload = $state(0);

	const statusLabel: Record<string, [string, string]> = {
		pending: ['En attente', ''],
		running: ['En cours', 'accent'],
		done: ['Terminée', 'ok'],
		failed: ['Échec', 'bad']
	};

	$effect(() => {
		void reload;
		api<SystemInfo>('GET', '/system').then((r) => (sys = r)).catch((e) => (error = errorMessage(e)));
	});

	$effect(() => {
		if (!can('tasks.read')) return;
		void reload;
		const q = status ? `?status=${status}` : '';
		api<{ tasks: Task[] }>('GET', '/tasks' + q)
			.then((r) => (tasks = r.tasks))
			.catch((e) => (error = errorMessage(e)));
	});

	// A failed task looked at: it no longer counts in "Tâches en échec".
	async function acknowledge(body: { ids?: number[]; all?: boolean }) {
		error = '';
		try {
			const r = await api<{ acknowledged: number[] }>('POST', '/tasks/acknowledge', body);
			toast(`${r.acknowledged.length} tâche(s) acquittée(s)`);
			reload++;
		} catch (e) {
			error = errorMessage(e);
		}
	}
	const canAck = $derived(can('tasks.write'));

	// Health alerts.
	let alerts = $state<HealthAlert[]>([]);
	let showResolved = $state(false);
	const open = $derived(alerts.filter((a) => !a.resolved_at));
	const resolved = $derived(alerts.filter((a) => a.resolved_at));
	function alertDetail(a: HealthAlert): string {
		const d = a.details ?? {};
		if (a.kind === 'replication_failed') {
			return ((d.links as { partner: string; error?: string }[] | undefined) ?? []).map((l) => `${l.partner}${l.error ? ' : ' + l.error : ''}`).join(' · ');
		}
		const e = d.error;
		return typeof e === 'string' && e && !['gelf_failing'].includes(a.kind) ? e : '';
	}

	// GELF export.
	let gelf = $state<GELFSettings | null>(null);
	let editing = $state(false);
	let busy = $state(false);
	let testResult = $state<{ ok: boolean; text: string } | null>(null);
	let fieldErr = $state<Record<string, string>>({});
	let form = $state({ enabled: false, host: '', port: 12201, transport: 'tcp' as GELFSettings['transport'], ca: '', source: '', streams: [] as GELFStream[] });
	const canExport = $derived(can('monitoring.export'));

	$effect(() => {
		if (!can('system.read')) return;
		void reload;
		api<{ alerts: HealthAlert[] }>('GET', '/monitoring/alerts').then((r) => (alerts = r.alerts)).catch(() => {});
		api<GELFSettings>('GET', '/monitoring/gelf').then((r) => (gelf = r)).catch(() => {});
	});

	const transports: Record<GELFSettings['transport'], string> = { udp: 'GELF UDP', tcp: 'GELF TCP', tls: 'GELF TCP + TLS' };
	const gelfChip = $derived.by((): [string, string] => {
		switch (gelf?.status.state) {
			case 'ok': return ['Actif', 'ok'];
			case 'waiting': return ['Actif, rien envoyé encore', 'accent'];
			case 'failing': return ['En échec', 'bad'];
		}
		return ['Arrêté', ''];
	});

	function edit() {
		if (!gelf) return;
		form = { enabled: gelf.enabled || !gelf.host, host: gelf.host, port: gelf.port, transport: gelf.transport, ca: gelf.ca_certificate,
			source: gelf.source, streams: [...gelf.streams] };
		fieldErr = {};
		editing = true;
	}

	const fieldTexts: Record<string, string> = { required: 'obligatoire', invalid: 'valeur invalide' };
	async function saveGELF(body: Record<string, unknown>): Promise<boolean> {
		busy = true;
		error = '';
		try {
			gelf = await api<GELFSettings>('PUT', '/monitoring/gelf', body);
			fieldErr = {};
			return true;
		} catch (e) {
			if (e instanceof ApiError && e.code === 'validation_failed') fieldErr = (e.details?.fields ?? {}) as Record<string, string>;
			else error = errorMessage(e);
			return false;
		} finally {
			busy = false;
		}
	}
	async function submit() {
		const ok = await saveGELF({ enabled: form.enabled, host: form.host.trim(), port: Number(form.port), transport: form.transport,
			ca_certificate: form.transport === 'tls' ? form.ca : '', source: form.source.trim(), streams: form.streams });
		if (ok) {
			editing = false;
			toast('Export Graylog enregistré');
		}
	}
	async function toggle() {
		if (!gelf) return;
		if (!gelf.host) return edit();
		if (await saveGELF({ enabled: !gelf.enabled })) toast(gelf.enabled ? 'Export Graylog activé' : 'Export Graylog arrêté');
		else if (Object.keys(fieldErr).length) edit();
	}
	async function sendTest() {
		testResult = null;
		busy = true;
		try {
			const r = await api<{ ok: boolean; error?: string; duration_ms: number }>('POST', '/monitoring/gelf/test');
			testResult = r.ok
				? { ok: true, text: `Message de test envoyé (${r.duration_ms} ms) : cherchez « LibreDS GELF test message » dans Graylog.${gelf?.transport === 'udp' ? ' En UDP, l’envoi n’est pas confirmé par le serveur.' : ''}` }
				: { ok: false, text: `Échec : ${gelfErrors[r.error ?? ''] ?? r.error}.` };
		} catch (e) {
			testResult = { ok: false, text: errorMessage(e) };
		} finally {
			busy = false;
		}
	}
	function setTransport(t: GELFSettings['transport']) {
		form.transport = t;
	}
</script>

<svelte:head><title>Supervision — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<h1>Supervision</h1>
		<p>Alertes de santé, export vers Graylog, état du serveur LibreDS, de sa base et de la file de tâches.</p>
	</div>
</div>

{#if error}<div class="alert error">{error}</div>{/if}

{#if can('system.read')}
	<section class="card">
		<div class="row" style="justify-content: space-between; padding: 16px 16px 8px">
			<h2>Alertes ({open.length})</h2>
			<span class="muted small">Vérifiées chaque minute par la console principale.</span>
		</div>
		<div style="overflow-x: auto">
			<table class="t">
				<thead><tr><th>Gravité</th><th>Alerte</th><th>Domaine</th><th>Depuis</th></tr></thead>
				<tbody>
					{#each open as a (a.key)}
						<tr>
							<td><span class="chip {alertSeverities[a.severity][1]}">{alertSeverities[a.severity][0]}</span></td>
							<td>
								{alertText(a)}
								{#if alertDetail(a)}<div class="muted small">{alertDetail(a)}</div>{/if}
							</td>
							<td>{alertDomains[a.domain] ?? a.domain}</td>
							<td class="small">{formatDate(a.raised_at)}</td>
						</tr>
					{:else}
						<tr><td colspan="4" class="muted">Aucune alerte : tout fonctionne.</td></tr>
					{/each}
				</tbody>
			</table>
		</div>
		{#if resolved.length}
			<div style="padding: 8px 16px 14px">
				<button type="button" class="btn sm" onclick={() => (showResolved = !showResolved)}>
					{showResolved ? 'Masquer' : 'Afficher'} les alertes résolues depuis 24 h ({resolved.length})
				</button>
				{#if showResolved}
					<ul class="resolved">
						{#each resolved as a (a.key)}
							<li><span class="muted small">{formatDate(a.resolved_at)}</span> {alertText(a)}</li>
						{/each}
					</ul>
				{/if}
			</div>
		{/if}
	</section>
{/if}

{#if gelf}
	<section class="card pad stack">
		<div class="row" style="justify-content: space-between">
			<div class="row">
				<h2>Export Graylog (GELF)</h2>
				<span class="chip {gelfChip[1]}">{gelfChip[0]}</span>
			</div>
			{#if canExport}
				<div class="row">
					<button type="button" class="btn sm" onclick={edit} disabled={busy}>Configurer</button>
					{#if gelf.host}
						<button type="button" class="btn sm" onclick={toggle} disabled={busy}>{gelf.enabled ? 'Arrêter' : 'Activer'}</button>
						<button type="button" class="btn sm" onclick={sendTest} disabled={busy}>Envoyer un message de test</button>
					{/if}
				</div>
			{/if}
		</div>
		{#if testResult}<div class="alert {testResult.ok ? 'ok' : 'error'}">{testResult.text}</div>{/if}
		{#if gelf.host}
			<dl class="kv">
				<dt>Destination</dt><dd class="mono">{gelf.host.includes(':') ? `[${gelf.host}]` : gelf.host}:{gelf.port}</dd>
				<dt>Protocole</dt><dd>{transports[gelf.transport]}</dd>
				<dt>Flux exportés</dt>
				<dd class="row">
					{#each gelfStreams.filter((x) => gelf?.streams.includes(x.key as GELFStream)) as st (st.key)}<span class="chip">{st.label}</span>{/each}
				</dd>
				{#if gelf.enabled}
					<dt>Dernier envoi</dt><dd>{gelf.status.last_sent_at ? formatDate(gelf.status.last_sent_at) : '—'}{gelf.status.pending ? ` · ${gelf.status.pending} en attente` : ''}</dd>
					{#if gelf.status.state === 'failing'}
						<dt>Erreur</dt><dd style="color: var(--danger)">{gelfErrors[gelf.status.last_error] ?? gelf.status.last_error} ({formatDate(gelf.status.last_error_at)}) — nouvel essai automatique, rien n’est perdu jusqu’à 100 000 événements en attente.</dd>
					{/if}
					{#if gelf.status.dropped}
						<dt>Perdus</dt><dd>{gelf.status.dropped} événement(s) (file pleine), le dernier le {formatDate(gelf.status.dropped_at)}</dd>
					{/if}
				{/if}
			</dl>
		{:else}
			<p class="muted">Envoyez l’audit, les connexions, les tentatives, les mauvais jetons, les alertes et les authentifications RADIUS / TACACS+ à un serveur Graylog (ou tout serveur GELF).{canExport ? '' : ' Seul l’administrateur global peut le configurer.'}</p>
		{/if}
	</section>
{/if}

{#if editing && gelf}
	<Modal title="Export Graylog (GELF)" onclose={() => (editing = false)}>
		<form class="stack" novalidate onsubmit={(e) => { e.preventDefault(); submit(); }}>
			<label class="check"><input type="checkbox" bind:checked={form.enabled} /> Exporter les événements</label>
			<div class="g2">
				<label class="field">
					Serveur
					<input class="inp" bind:value={form.host} placeholder="graylog.entreprise.lan" autocomplete="off" spellcheck="false" />
					{#if fieldErr.host}<span class="ferr">{form.host ? 'nom ou adresse IP, sans port ni « tcp:// »' : fieldTexts[fieldErr.host]}</span>{/if}
				</label>
				<label class="field">
					Port
					<input class="inp" type="number" min="1" max="65535" inputmode="numeric" bind:value={form.port} />
					{#if fieldErr.port}<span class="ferr">{fieldTexts[fieldErr.port] ?? fieldErr.port}</span>{/if}
				</label>
			</div>
			<label class="field">
				Protocole
				<select class="inp" value={form.transport} onchange={(e) => setTransport(e.currentTarget.value as GELFSettings['transport'])}>
					<option value="tcp">GELF TCP</option>
					<option value="tls">GELF TCP + TLS (recommandé hors du réseau local)</option>
					<option value="udp">GELF UDP (sans confirmation, messages perdus si le serveur est arrêté)</option>
				</select>
			</label>
			{#if form.transport === 'tls'}
				<label class="field">
					Autorité du certificat du serveur (PEM, facultatif)
					<textarea class="inp mono" rows="4" bind:value={form.ca} placeholder="-----BEGIN CERTIFICATE-----" spellcheck="false"></textarea>
					<span class="muted small">Inutile si le certificat est reconnu par le système ou signé par la CA interne de LibreDS.</span>
					{#if fieldErr.ca_certificate}<span class="ferr">certificat PEM attendu</span>{/if}
				</label>
			{/if}
			<label class="field">
				Nom de la source (champ « source » dans Graylog, facultatif)
				<input class="inp" bind:value={form.source} placeholder="nom de la machine" autocomplete="off" spellcheck="false" />
				{#if fieldErr.source}<span class="ferr">lettres, chiffres, « . », « - » et « _ » seulement</span>{/if}
			</label>
			<fieldset class="stack">
				<legend>Flux exportés</legend>
				{#each gelfStreams as st (st.key)}
					<label class="check">
						<input type="checkbox" value={st.key} bind:group={form.streams} />
						<span>{st.label}<br /><span class="muted small">{st.hint}</span></span>
					</label>
				{/each}
				{#if fieldErr.streams}<span class="ferr">choisissez au moins un flux</span>{/if}
			</fieldset>
			<p class="muted small">Les secrets ne sont jamais envoyés : d’un jeton refusé, seuls son préfixe et son identifiant le sont.</p>
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (editing = false)}>Annuler</button>
				<button type="submit" class="btn primary" disabled={busy}>Enregistrer</button>
			</div>
		</form>
	</Modal>
{/if}

{#if sys}
	<section class="card pad">
		<dl class="kv">
			<dt>Version</dt>
			<dd>
				{sys.version}
				{#if sys.update?.available}<span class="chip warn">Version {sys.update.latest} disponible</span>
					<span class="muted small">— <span class="mono">sudo apt update && sudo apt upgrade</span> ·</span>
				{:else if sys.update?.latest}<span class="chip ok">À jour</span>{/if}
				{#if sys.update?.disabled}<span class="muted small">vérification des mises à jour désactivée</span>
				{:else if sys.update?.error}<span class="muted small">vérification impossible ({sys.update.error})</span>
				{:else if sys.update?.checked_at}<span class="muted small">vérifié le {formatDate(sys.update.checked_at)}</span>{/if}
			</dd>
			<dt>Démarrée le</dt><dd>{formatDate(sys.started_at)}</dd>
			<dt>PostgreSQL</dt><dd>{sys.database.server_version}</dd>
			<dt>Migrations</dt><dd>{sys.database.applied_migrations} appliquée(s){sys.database.pending_migrations.length ? `, ${sys.database.pending_migrations.length} en attente` : ''}</dd>
			<dt>Tâches</dt>
			<dd class="row">
				{#each Object.entries(statusLabel) as [k, [label, cls]] (k)}<span class="chip {cls}">{label} : {sys.tasks[k] ?? 0}</span>{/each}
			</dd>
		</dl>
	</section>
{/if}

{#if can('tasks.read')}
	<section class="card">
		<div class="row" style="justify-content: space-between; padding: 16px 16px 8px">
			<h2>Tâches récentes</h2>
			<select class="inp" style="width: auto" bind:value={status} aria-label="Filtrer par statut">
				<option value="">Tous les statuts</option>
				{#each Object.entries(statusLabel) as [k, [label]] (k)}<option value={k}>{label}</option>{/each}
			</select>
		</div>
		{#if canAck && (sys?.tasks.failed ?? 0) > 0}
			<div class="row" style="padding: 0 16px 8px; justify-content: space-between">
				<span class="muted small">{sys?.tasks.failed} tâche(s) en échec à examiner. Acquitter une tâche la retire du compteur, elle reste listée.</span>
				<button type="button" class="btn sm" onclick={() => acknowledge({ all: true })}>Tout acquitter</button>
			</div>
		{/if}
		<div style="overflow-x: auto">
			<table class="t">
				<thead><tr><th>#</th><th>Type</th><th>Statut</th><th>Tentatives</th><th>Prévue</th><th>Dernière erreur</th><th></th></tr></thead>
				<tbody>
					{#each tasks as t (t.id)}
						<tr>
							<td class="mono">{t.id}</td>
							<td class="mono">{t.kind}</td>
							<td>
								{#if t.acknowledged_at}<span class="chip" title="Acquittée par {t.acknowledged_by} le {formatDate(t.acknowledged_at)}">Échec acquitté</span>
								{:else}<span class="chip {statusLabel[t.status][1]}">{statusLabel[t.status][0]}</span>{/if}
							</td>
							<td>{t.attempts}/{t.max_attempts}</td>
							<td>{formatDate(t.finished_at ?? t.run_at)}</td>
							<td class="small" style="color: var(--danger)">{t.last_error ?? ''}</td>
							<td>
								{#if canAck && t.status === 'failed' && !t.acknowledged_at}<button type="button" class="btn sm" onclick={() => acknowledge({ ids: [t.id] })}>Acquitter</button>{/if}
							</td>
						</tr>
					{:else}
						<tr><td colspan="7" class="muted">Aucune tâche.</td></tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>
{/if}

<style>
	.kv { display: grid; grid-template-columns: max-content 1fr; gap: 10px 24px; margin: 0; }
	.kv dt { color: var(--muted); }
	.kv dd { margin: 0; overflow-wrap: anywhere; }
	.resolved { margin: 8px 0 0; padding-left: 18px; }
	.resolved li { margin: 4px 0; }
	fieldset { border: 0; padding: 0; margin: 0; }
	.ferr { color: var(--danger); font-size: 12px; font-weight: 400; }
	legend { font-weight: 600; margin-bottom: 4px; }
	.check { display: flex; gap: 8px; align-items: flex-start; }
	.g2 { display: grid; grid-template-columns: 2fr 1fr; gap: 12px; }
	@media (max-width: 560px) { .g2 { grid-template-columns: 1fr; } }
</style>
