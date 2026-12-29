<script lang="ts">
	// Backups: encrypted archives of LibreDS and of the directory, their
	// destinations, the runs and how to restore them.
	import { onDestroy, onMount } from 'svelte';
	import Modal from '#lib/components/Modal.svelte';
	import {
		ApiError,
		api,
		type BackupDestination,
		type BackupDestinationConfig,
		type BackupKind,
		type BackupOverview,
		type BackupRun,
		type BackupSettings
	} from '#lib/api.ts';
	import { errorMessage, formatBytes, formatDate, relative } from '#lib/i18n.ts';
	import { can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';

	let data = $state<BackupOverview | null>(null);
	let error = $state('');
	let busy = $state(false);
	const canWrite = $derived(can('backups.write'));
	let timer: ReturnType<typeof setTimeout> | undefined;

	// Settings form.
	let enabled = $state(false);
	let scheduleTime = $state('02:30');
	let keepDaily = $state(14);
	let keepMonthly = $state(6);
	let keepLocal = $state(3);
	let includeDirectory = $state(true);
	let recipients = $state('');
	let fieldErr = $state<Record<string, string>>({});

	function fill(s: BackupSettings) {
		enabled = s.enabled;
		scheduleTime = s.schedule_time;
		keepDaily = s.keep_daily;
		keepMonthly = s.keep_monthly;
		keepLocal = s.keep_local;
		includeDirectory = s.include_directory;
		recipients = s.recipients.join('\n');
	}

	const running = $derived(!!data?.runs.some((r) => r.status === 'queued' || r.status === 'running'));

	async function load(refill = true) {
		try {
			const d = await api<BackupOverview>('GET', '/backups');
			data = d;
			if (refill) fill(d.settings);
			error = '';
		} catch (err) {
			error = errorMessage(err);
		}
		clearTimeout(timer);
		if (running) timer = setTimeout(() => load(false), 3000);
	}
	onMount(() => load());
	onDestroy(() => clearTimeout(timer));

	const recipientLines = $derived(
		recipients
			.split('\n')
			.map((l) => l.trim())
			.filter((l) => l && !l.startsWith('#'))
	);
	const dirty = $derived(
		!!data &&
			(enabled !== data.settings.enabled ||
				scheduleTime !== data.settings.schedule_time ||
				Number(keepDaily) !== data.settings.keep_daily ||
				Number(keepMonthly) !== data.settings.keep_monthly ||
				Number(keepLocal) !== data.settings.keep_local ||
				includeDirectory !== data.settings.include_directory ||
				recipientLines.join('\n') !== data.settings.recipients.join('\n'))
	);

	const settingsCodes: Record<string, string> = {
		invalid: 'valeur invalide',
		required: 'au moins une clé est nécessaire pour activer les sauvegardes',
		too_many: '10 clés au plus',
		incompatible: 'clés post-quantiques (age1pq1…) et classiques ne peuvent pas être mélangées',
		ssh_type: 'clé SSH acceptée seulement en ed25519 ou RSA : créez-la avec ssh-keygen -t ed25519 (ECDSA et clés FIDO refusées)',
		post_quantum: 'clé SSH post-quantique (ssh-mldsa…) refusée : pour une clé post-quantique, utilisez age-keygen -pq (age1pq1…)',
		out_of_range: 'hors des limites'
	};
	function settingsError(f: string, code: string) {
		if (f === 'recipients' && code === 'invalid') return 'une ligne n’est pas une clé publique age (age1…) ni SSH (ssh-ed25519, ssh-rsa)';
		if (f === 'schedule_time' && code === 'invalid') return 'heure au format HH:MM';
		return settingsCodes[code] ?? code;
	}

	async function saveSettings() {
		busy = true;
		try {
			const s = await api<BackupSettings>('PUT', '/backups/settings', {
				enabled,
				schedule_time: scheduleTime,
				keep_daily: Number(keepDaily),
				keep_monthly: Number(keepMonthly),
				keep_local: Number(keepLocal),
				include_directory: includeDirectory,
				recipients: recipientLines
			});
			fieldErr = {};
			fill(s);
			toast('Réglages des sauvegardes enregistrés');
			await load(false);
		} catch (err) {
			if (err instanceof ApiError && err.code === 'validation_failed') {
				fieldErr = (err.details?.fields ?? {}) as Record<string, string>;
			} else {
				error = errorMessage(err);
			}
		} finally {
			busy = false;
		}
	}

	async function startNow() {
		busy = true;
		try {
			await api<BackupRun>('POST', '/backups/run');
			toast('Sauvegarde lancée');
			await load(false);
		} catch (err) {
			error = errorMessage(err);
		} finally {
			busy = false;
		}
	}

	// Destinations.
	const kinds: { key: BackupKind; label: string; help: string }[] = [
		{ key: 'folder', label: 'Dossier', help: 'Disque, clé USB ou partage NFS monté sur ce serveur' },
		{ key: 'sftp', label: 'SFTP', help: 'Serveur SSH (clé générée par LibreDS ou mot de passe)' },
		{ key: 's3', label: 'S3 compatible', help: 'MinIO, Garage, Ceph, stockage objet d’un hébergeur' },
		{ key: 'smb', label: 'Partage Windows (SMB)', help: 'NAS ou serveur de fichiers, signature SMB exigée' },
		{ key: 'webdav', label: 'WebDAV', help: 'Nextcloud, ownCloud ou serveur WebDAV en HTTPS' }
	];
	const kindLabel = (k: string) => kinds.find((x) => x.key === k)?.label ?? k;

	function where(d: BackupDestination): string {
		const c = d.config;
		switch (d.kind) {
			case 'folder':
				return c.path ?? '';
			case 'sftp':
				return `${c.username}@${c.host}${c.port && c.port !== 22 ? ':' + c.port : ''}:${c.path || '~'}`;
			case 's3':
				return `${c.endpoint}/${c.bucket}${c.prefix ? '/' + c.prefix.replace(/\/$/, '') : ''}`;
			case 'smb':
				return `\\\\${c.host}\\${c.share}${c.path ? '\\' + c.path.replaceAll('/', '\\') : ''}`;
			case 'webdav':
				return c.url ?? '';
		}
		return '';
	}

	let dOpen = $state(false);
	let dEdit = $state<BackupDestination | null>(null);
	let dKind = $state<BackupKind>('folder');
	let dName = $state('');
	let dCfg = $state<BackupDestinationConfig>({});
	let dPassword = $state('');
	let dSecretKey = $state('');
	let dNewKey = $state(false);
	let dResetHostKey = $state(false);
	let dErr = $state<Record<string, string>>({});
	let dError = $state('');
	let created = $state<BackupDestination | null>(null);
	let copied = $state('');

	function openDestination(d: BackupDestination | null) {
		dEdit = d;
		dKind = d?.kind ?? 'folder';
		dName = d?.name ?? '';
		dCfg = d ? { ...d.config } : { auth: 'key' };
		dPassword = '';
		dSecretKey = '';
		dNewKey = false;
		dResetHostKey = false;
		dErr = {};
		dError = '';
		dOpen = true;
	}

	const destCodes: Record<string, string> = {
		required: 'obligatoire',
		invalid: 'valeur invalide',
		taken: 'ce nom est déjà pris',
		not_allowed: 'dossier non autorisé',
		out_of_range: 'hors des limites',
		https_required: 'adresse en https:// exigée',
		too_long: 'trop long'
	};
	function dField(f: string): string {
		const code = dErr[f] ?? dErr['config.' + f];
		if (!code) return '';
		if (f === 'path' && code === 'not_allowed')
			return `le dossier doit être sous ${data?.folder_roots.join(', ')} (hors du dossier de données de LibreDS)`;
		if (f === 'host_key' && code === 'invalid') return 'empreinte SHA256:… ou ligne de clé publique attendue';
		return destCodes[code] ?? code;
	}

	async function saveDestination(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		try {
			const body: Record<string, unknown> = { name: dName.trim(), config: dCfg };
			if (!dEdit) body.kind = dKind;
			if (dPassword) body.password = dPassword;
			if (dSecretKey) body.secret_key = dSecretKey;
			if (dNewKey) body.new_key = true;
			if (dResetHostKey) body.reset_host_key = true;
			const d = dEdit
				? await api<BackupDestination>('PUT', `/backups/destinations/${dEdit.id}`, body)
				: await api<BackupDestination>('POST', '/backups/destinations', body);
			dOpen = false;
			toast(dEdit ? 'Destination modifiée' : 'Destination ajoutée : testez-la');
			if (d.kind === 'sftp' && d.config.auth === 'key' && (!dEdit || dNewKey)) {
				created = d;
				copied = '';
			}
			await load(false);
		} catch (err) {
			if (err instanceof ApiError && err.code === 'validation_failed') {
				dErr = (err.details?.fields ?? {}) as Record<string, string>;
				dError = '';
			} else {
				dError = errorMessage(err);
			}
		} finally {
			busy = false;
		}
	}

	let testing = $state('');
	async function testDestination(d: BackupDestination) {
		testing = d.id;
		try {
			const r = await api<BackupDestination>('POST', `/backups/destinations/${d.id}/test`);
			if (r.status === 'ok') toast(`« ${d.name} » : écriture, lecture et suppression réussies`);
			else toast(`« ${d.name} » : échec du test`);
			await load(false);
		} catch (err) {
			error = errorMessage(err);
		} finally {
			testing = '';
		}
	}

	async function toggleDestination(d: BackupDestination) {
		try {
			await api('PUT', `/backups/destinations/${d.id}`, { enabled: !d.enabled });
			await load(false);
		} catch (err) {
			error = errorMessage(err);
		}
	}

	async function removeDestination(d: BackupDestination) {
		if (!window.confirm(`Supprimer la destination « ${d.name} » ? Les archives déjà copiées y restent ; LibreDS n’y enverra plus rien.`)) return;
		try {
			await api('DELETE', `/backups/destinations/${d.id}`);
			toast('Destination supprimée');
			await load(false);
		} catch (err) {
			error = errorMessage(err);
		}
	}

	async function copy(what: string, text: string) {
		await navigator.clipboard.writeText(text);
		copied = what;
	}

	// Runs.
	const steps: Record<string, string> = {
		database: 'export de la base',
		directory: 'sauvegarde de l’annuaire par le contrôleur',
		archive: 'vérification et chiffrement',
		copy: 'copie vers les destinations',
		retention: 'rétention'
	};
	const checkNames: Record<string, string> = { database: 'Base de données', directory: 'Annuaire', files: 'Fichiers', restore: 'Restauration' };
	function runChip(r: BackupRun) {
		switch (r.status) {
			case 'queued':
				return { cls: 'accent', text: 'En attente' };
			case 'running':
				return { cls: 'accent', text: 'En cours' };
			case 'ok':
				return { cls: 'ok', text: 'Réussie' };
			case 'partial':
				return { cls: 'warn', text: 'Partielle' };
			default:
				return { cls: 'bad', text: 'Échec' };
		}
	}
	const copiesOk = (r: BackupRun) => r.destinations.filter((d) => d.status === 'ok').length;
	let detail = $state<BackupRun | null>(null);
	const lastOk = $derived(data?.runs.find((r) => r.status === 'ok' || r.status === 'partial'));
	const lastTested = $derived(data?.runs.find((r) => r.restore_tested_at));

	const chip = $derived.by(() => {
		if (!data?.settings.configured) return { cls: '', text: 'Non configurées' };
		if (!data.settings.enabled) return { cls: 'warn', text: 'Planification arrêtée' };
		return { cls: 'ok', text: 'Actives' };
	});
	const archiveName = $derived(lastOk?.file_name ?? 'libreds-backup-AAAAMMJJTHHMMSSZ.tar.age');
</script>

<svelte:head><title>Sauvegardes — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<div class="muted small">Administration / Sauvegardes</div>
		<div class="title-row">
			<h1>Sauvegardes</h1>
			{#if data}<span class="chip {chip.cls}">{chip.text}</span>{/if}
		</div>
		<p>
			Base LibreDS, configuration, clé maîtresse, autorités internes et annuaire (<code>samba-tool domain backup offline</code>) : vérifiés,
			chiffrés pour vos clés publiques, puis copiés vers les destinations.
		</p>
	</div>
	{#if canWrite && data}
		<button type="button" class="btnp" disabled={busy || running || !data.settings.configured} onclick={startNow}>
			{running ? 'Sauvegarde en cours…' : 'Sauvegarder maintenant'}
		</button>
	{/if}
</div>

{#if error}<div class="alert error" style="margin-bottom: 12px">{error}</div>{/if}

{#if data}
	{#if !data.settings.configured}
		<div class="alert warn" style="margin-bottom: 12px">
			Aucune clé de chiffrement : ajoutez au moins une clé publique (ci-dessous) pour pouvoir sauvegarder. Seule la clé privée correspondante,
			gardée hors de ce serveur, pourra relire les archives.
		</div>
	{:else if data.destinations.filter((d) => d.enabled).length === 0}
		<div class="alert warn" style="margin-bottom: 12px">
			Les archives ne sont conservées que sur ce serveur : ajoutez une destination (disque externe, NAS, SFTP, S3…) pour les externaliser.
		</div>
	{/if}
	{#if data.settings.include_directory && data.controllers.length === 0}
		<div class="alert info small" style="margin-bottom: 12px">
			Aucun contrôleur ne peut sauvegarder l’annuaire pour l’instant : il faut un compagnon <code>libreds-dc</code> 0.10.0 ou plus récent. Les
			sauvegardes seront partielles (LibreDS seul) en attendant.
		</div>
	{/if}

	<div class="stats">
		<div class="card pad stat">
			<span class="muted small">Dernière sauvegarde</span>
			<b>{lastOk ? relative(lastOk.finished_at ?? lastOk.created_at) : 'aucune'}</b>
			{#if lastOk}<span class="muted small">{formatBytes(lastOk.size)} · {copiesOk(lastOk)} / {lastOk.destinations.length} copie(s)</span>{/if}
		</div>
		<div class="card pad stat">
			<span class="muted small">Prochaine</span>
			<b>{data.settings.next_run ? formatDate(data.settings.next_run) : '—'}</b>
			<span class="muted small">{data.settings.enabled ? `chaque jour à ${data.settings.schedule_time}` : 'planification arrêtée'}</span>
		</div>
		<div class="card pad stat">
			<span class="muted small">Restauration testée</span>
			<b>{lastTested?.restore_tested_at ? relative(lastTested.restore_tested_at) : 'jamais'}</b>
			<span class="muted small">{lastTested ? `archive du ${formatDate(lastTested.created_at)}` : 'voir « Restaurer » plus bas'}</span>
		</div>
		<div class="card pad stat">
			<span class="muted small">Annuaire</span>
			<b>{data.controllers.length ? data.controllers.join(', ') : 'aucun contrôleur'}</b>
			<span class="muted small">{data.disk_free != null ? `${formatBytes(data.disk_free)} libres sur ce serveur` : ''}</span>
		</div>
	</div>

	<div class="cols">
		<section class="card pad stack half">
			<h2>Planification et conservation</h2>
			<label class="row check">
				<input type="checkbox" bind:checked={enabled} disabled={!canWrite} />
				<span>Sauvegarde automatique chaque jour</span>
			</label>
			<div class="g2">
				<label class="field">
					Heure (heure du serveur)
					<input class="inp" type="time" bind:value={scheduleTime} disabled={!canWrite} />
					{#if fieldErr.schedule_time}<span class="ferr">{settingsError('schedule_time', fieldErr.schedule_time)}</span>{/if}
				</label>
				<label class="field">
					Copies locales gardées
					<input class="inp" type="number" min="1" max="60" bind:value={keepLocal} disabled={!canWrite} />
					{#if fieldErr.keep_local}<span class="ferr">{settingsError('keep_local', fieldErr.keep_local)}</span>{/if}
				</label>
				<label class="field">
					Jours gardés sur les destinations
					<input class="inp" type="number" min="1" max="366" bind:value={keepDaily} disabled={!canWrite} />
					{#if fieldErr.keep_daily}<span class="ferr">{settingsError('keep_daily', fieldErr.keep_daily)}</span>{/if}
				</label>
				<label class="field">
					Mois gardés (une par mois)
					<input class="inp" type="number" min="0" max="120" bind:value={keepMonthly} disabled={!canWrite} />
					{#if fieldErr.keep_monthly}<span class="ferr">{settingsError('keep_monthly', fieldErr.keep_monthly)}</span>{/if}
				</label>
			</div>
			<label class="row check">
				<input type="checkbox" bind:checked={includeDirectory} disabled={!canWrite} />
				<span>Inclure l’annuaire (sauvegarde faite par un contrôleur, sans arrêter Samba)</span>
			</label>
			<p class="muted small" style="margin: 0">
				Sur chaque destination, LibreDS garde la dernière archive de chacun des {keepDaily} derniers jours et de chacun des {keepMonthly}
				derniers mois, et supprime les plus anciennes (seulement ses propres archives <code>libreds-backup-…</code>).
			</p>
		</section>

		<section class="card pad stack half">
			<h2>Chiffrement</h2>
			<label class="field">
				Clés publiques (une par ligne)
				<textarea class="inp mono keys" rows="4" bind:value={recipients} spellcheck="false" disabled={!canWrite}
					placeholder="age1… ou ssh-ed25519 AAAA…"></textarea>
				{#if fieldErr.recipients}<span class="ferr">{settingsError('recipients', fieldErr.recipients)}</span>{/if}
			</label>
			<p class="muted small" style="margin: 0">
				Les archives sont chiffrées avec <a href="https://age-encryption.org" target="_blank" rel="noreferrer">age</a> pour chacune de ces clés.
				Créez la paire de clés sur un poste d’administration, <b>pas sur ce serveur</b>, et gardez la clé privée hors ligne (coffre, clé USB,
				gestionnaire de mots de passe) : sans elle, aucune restauration n’est possible.
			</p>
			<pre class="json">age-keygen -o libreds-backup.key
# la ligne « Public key: age1… » est à coller ci-dessus</pre>
		</section>
	</div>
	{#if canWrite}
		<div class="row" style="justify-content: flex-end; margin: 10px 0 18px">
			{#if data.settings.updated_by}<span class="muted small">Modifié le {formatDate(data.settings.updated_at)} par {data.settings.updated_by}</span>{/if}
			<button type="button" class="btnp" disabled={busy || !dirty} onclick={saveSettings}>Enregistrer</button>
		</div>
	{/if}

	<div class="section-head">
		<h2>Destinations</h2>
		{#if canWrite}<button type="button" class="btn" onclick={() => openDestination(null)}>+ Destination</button>{/if}
	</div>
	<section class="card">
		<div style="overflow-x: auto">
			<table class="t" style="min-width: 760px">
				<thead><tr><th>Nom</th><th>Type</th><th>Emplacement</th><th>État</th>{#if canWrite}<th></th>{/if}</tr></thead>
				<tbody>
					{#each data.destinations as d (d.id)}
						<tr class:off={!d.enabled}>
							<td><b>{d.name}</b></td>
							<td>{kindLabel(d.kind)}</td>
							<td class="mono small loc">{where(d)}</td>
							<td>
								{#if !d.enabled}<span class="chip">désactivée</span>
								{:else if d.status === 'ok'}<span class="chip ok">opérationnelle</span>
								{:else if d.status === 'failed'}<span class="chip bad">en échec</span>
								{:else}<span class="chip warn">non testée</span>{/if}
								{#if d.checked_at}<div class="muted small">{relative(d.checked_at)}</div>{/if}
								{#if d.status === 'failed' && d.last_error}<div class="small err-text">{d.last_error}</div>{/if}
							</td>
							{#if canWrite}
								<td style="text-align: right; white-space: nowrap">
									<button type="button" class="lnk" disabled={testing === d.id} onclick={() => testDestination(d)}>{testing === d.id ? 'Test…' : 'Tester'}</button> ·
									<button type="button" class="lnk" onclick={() => openDestination(d)}>Modifier</button> ·
									<button type="button" class="lnk" onclick={() => toggleDestination(d)}>{d.enabled ? 'Désactiver' : 'Activer'}</button> ·
									<button type="button" class="lnk bad-t" onclick={() => removeDestination(d)}>Supprimer</button>
								</td>
							{/if}
						</tr>
					{:else}
						<tr><td colspan="5" class="muted small">Aucune destination : les archives restent sur ce serveur ({data.data_dir}/backups/archives).</td></tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>

	<div class="section-head"><h2>Historique</h2></div>
	<section class="card">
		<div style="overflow-x: auto">
			<table class="t" style="min-width: 860px">
				<thead><tr><th>Date</th><th>Taille</th><th>Contenu</th><th>État</th><th>Copies</th><th>Restauration testée</th><th></th></tr></thead>
				<tbody>
					{#each data.runs as r (r.id)}
						{@const c = runChip(r)}
						<tr>
							<td>
								<b>{formatDate(r.started_at ?? r.created_at)}</b>
								<div class="muted small">{r.trigger === 'manual' ? `manuelle${r.requested_by ? ' · ' + r.requested_by : ''}` : r.trigger === 'update' ? 'avant une mise à jour' : 'planifiée'}</div>
							</td>
							<td>{r.size ? formatBytes(r.size) : '—'}</td>
							<td class="small">
								{#if r.status === 'ok' || r.status === 'partial'}
									Base {formatBytes(r.contents.database_size)} · {r.contents.files ?? 0} fichiers
									<div class="muted">{r.contents.directory ? `Annuaire ${r.contents.directory} (${formatBytes(r.contents.directory_size)})` : 'Sans annuaire'}</div>
								{:else}—{/if}
							</td>
							<td>
								<span class="chip {c.cls}">{c.text}</span>
								{#if r.status === 'running' && r.step}<div class="muted small">{steps[r.step] ?? r.step}…</div>{/if}
								{#if r.status === 'failed' && r.error}<div class="small err-text">{r.error}</div>{/if}
							</td>
							<td class="small">
								{#if r.destinations.length}{copiesOk(r)} / {r.destinations.length}{:else}<span class="muted">locale</span>{/if}
							</td>
							<td class="small">
								{#if r.restore_tested_at}<span class="chip ok">Testée</span> <span class="muted">{relative(r.restore_tested_at)}</span>
								{:else if r.status === 'ok' || r.status === 'partial'}<span class="chip">Non testée</span>{:else}—{/if}
							</td>
							<td style="text-align: right; white-space: nowrap">
								<button type="button" class="lnk" onclick={() => (detail = r)}>Détails</button>
								{#if canWrite && r.local_present}
									· <a class="lnk" href={`/api/v1/backups/runs/${r.id}/download`} download>Télécharger</a>
								{/if}
							</td>
						</tr>
					{:else}
						<tr><td colspan="7" class="muted small">Aucune sauvegarde pour l’instant.</td></tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>

	<div class="section-head"><h2>Restaurer</h2></div>
	<section class="card pad stack">
		<p style="margin: 0">
			Avant chaque chiffrement, LibreDS relit l’export de la base en entier (<code>pg_restore</code>), ouvre l’archive de l’annuaire et vérifie la
			présence de la clé maîtresse. Pour un vrai test de restauration, sur ce serveur ou un autre, avec la clé privée :
		</p>
		<pre class="json">sudo libreds backup verify -identity libreds-backup.key -restore-test {archiveName}</pre>
		<p class="muted small" style="margin: 0">
			La base est restaurée dans une base temporaire puis supprimée ; le test apparaît dans la colonne « Restauration testée ». Pour remettre
			l’archive en place (une copie de l’état actuel est faite avant) :
		</p>
		<pre class="json">sudo systemctl stop libreds
sudo libreds backup restore -identity libreds-backup.key {archiveName}
sudo systemctl start libreds</pre>
		<p class="muted small" style="margin: 0">
			L’annuaire se restaure à part, sur un contrôleur à reconstruire, avec <code>samba-tool domain backup restore</code> : la commande indique
			où se trouve sa sauvegarde. Procédure complète : <code>docs/sauvegarde.md</code>.
		</p>
	</section>
{/if}

{#if dOpen}
	<Modal title={dEdit ? `Modifier « ${dEdit.name} »` : 'Nouvelle destination'} onclose={() => (dOpen = false)}>
		<form class="stack" novalidate onsubmit={saveDestination}>
			{#if !dEdit}
				<label class="field">
					Type
					<select class="inp" bind:value={dKind} onchange={() => { dCfg = { auth: 'key' }; dErr = {}; }}>
						{#each kinds as k (k.key)}<option value={k.key}>{k.label}</option>{/each}
					</select>
					<span class="muted small">{kinds.find((k) => k.key === dKind)?.help}</span>
				</label>
			{/if}
			<label class="field">
				Nom
				<input class="inp" bind:value={dName} maxlength="64" placeholder="NAS du siège" required />
				{#if dField('name')}<span class="ferr">{dField('name')}</span>{/if}
			</label>

			{#if dKind === 'folder'}
				<label class="field">
					Dossier
					<input class="inp mono" bind:value={dCfg.path} placeholder="/mnt/sauvegardes/libreds" spellcheck="false" />
					<span class="muted small">Sous {data?.folder_roots.join(', ')} ; le dossier doit exister et être modifiable par l’utilisateur <code>libreds</code>.</span>
					{#if dField('path')}<span class="ferr">{dField('path')}</span>{/if}
				</label>
			{:else if dKind === 'sftp' || dKind === 'smb'}
				<div class="g2">
					<label class="field">
						Serveur
						<input class="inp" bind:value={dCfg.host} placeholder="sauvegarde.example.test" spellcheck="false" />
						{#if dField('host')}<span class="ferr">{dField('host')}</span>{/if}
					</label>
					<label class="field">
						Port
						<input class="inp" type="number" min="1" max="65535" bind:value={dCfg.port} placeholder={dKind === 'sftp' ? '22' : '445'} />
						{#if dField('port')}<span class="ferr">{dField('port')}</span>{/if}
					</label>
					{#if dKind === 'smb'}
						<label class="field">
							Partage
							<input class="inp" bind:value={dCfg.share} placeholder="sauvegardes" spellcheck="false" />
							{#if dField('share')}<span class="ferr">{dField('share')}</span>{/if}
						</label>
						<label class="field">
							Domaine <span class="muted small">(facultatif)</span>
							<input class="inp" bind:value={dCfg.domain} placeholder="ENTREPRISE" spellcheck="false" />
						</label>
					{/if}
					<label class="field">
						Utilisateur
						<input class="inp" bind:value={dCfg.username} autocomplete="off" spellcheck="false" />
						{#if dField('username')}<span class="ferr">{dField('username')}</span>{/if}
					</label>
					<label class="field">
						Dossier <span class="muted small">(facultatif)</span>
						<input class="inp mono" bind:value={dCfg.path} placeholder={dKind === 'sftp' ? 'libreds' : 'libreds'} spellcheck="false" />
						{#if dField('path')}<span class="ferr">{dField('path')}</span>{/if}
					</label>
				</div>
				{#if dKind === 'sftp'}
					<fieldset class="box">
						<legend>Authentification</legend>
						<label class="row"><input type="radio" name="auth" value="key" bind:group={dCfg.auth} /> Clé SSH générée par LibreDS (recommandé)</label>
						<label class="row"><input type="radio" name="auth" value="password" bind:group={dCfg.auth} /> Mot de passe</label>
						{#if dCfg.auth === 'key' && dEdit?.config.public_key}
							<span class="muted small">Clé publique à autoriser sur le serveur :</span>
							<pre class="json">{dEdit.config.public_key}</pre>
							<label class="row small"><input type="checkbox" bind:checked={dNewKey} /> Générer une nouvelle clé</label>
						{/if}
					</fieldset>
					<label class="field">
						Clé du serveur <span class="muted small">(facultatif)</span>
						<input class="inp mono" bind:value={dCfg.host_key} placeholder="SHA256:… — vide : retenue à la première connexion" spellcheck="false" />
						{#if dField('host_key')}<span class="ferr">{dField('host_key')}</span>{/if}
						{#if dEdit?.config.host_key}
							<label class="row small"><input type="checkbox" bind:checked={dResetHostKey} /> Oublier la clé retenue (le serveur a été réinstallé)</label>
						{/if}
					</label>
				{/if}
				{#if dKind === 'smb' || dCfg.auth === 'password'}
					<label class="field">
						Mot de passe
						<input class="inp" type="password" bind:value={dPassword} autocomplete="new-password"
							placeholder={dEdit?.secret_set ? 'inchangé (jamais affiché)' : ''} />
						{#if dField('password')}<span class="ferr">{dField('password')}</span>{/if}
					</label>
				{/if}
			{:else if dKind === 's3'}
				<div class="g2">
					<label class="field span2">
						Point d’accès
						<input class="inp mono" bind:value={dCfg.endpoint} placeholder="s3.example.test" spellcheck="false" />
						{#if dField('endpoint')}<span class="ferr">{dField('endpoint')}</span>{/if}
					</label>
					<label class="field">
						Compartiment (bucket)
						<input class="inp mono" bind:value={dCfg.bucket} placeholder="libreds-sauvegardes" spellcheck="false" />
						{#if dField('bucket')}<span class="ferr">{dField('bucket')}</span>{/if}
					</label>
					<label class="field">
						Région
						<input class="inp" bind:value={dCfg.region} placeholder="us-east-1" spellcheck="false" />
					</label>
					<label class="field">
						Préfixe <span class="muted small">(facultatif)</span>
						<input class="inp mono" bind:value={dCfg.prefix} placeholder="libreds/" spellcheck="false" />
						{#if dField('prefix')}<span class="ferr">{dField('prefix')}</span>{/if}
					</label>
					<label class="field">
						Clé d’accès
						<input class="inp mono" bind:value={dCfg.access_key} autocomplete="off" spellcheck="false" />
						{#if dField('access_key')}<span class="ferr">{dField('access_key')}</span>{/if}
					</label>
					<label class="field span2">
						Clé secrète
						<input class="inp" type="password" bind:value={dSecretKey} autocomplete="new-password"
							placeholder={dEdit?.secret_set ? 'inchangée (jamais affichée)' : ''} />
						{#if dField('secret_key')}<span class="ferr">{dField('secret_key')}</span>{/if}
					</label>
				</div>
				<label class="row small"><input type="checkbox" bind:checked={dCfg.path_style} /> Adresses de chemin (<code>point-d’accès/bucket</code>, MinIO, Garage)</label>
			{:else if dKind === 'webdav'}
				<label class="field">
					Adresse du dossier
					<input class="inp mono" bind:value={dCfg.url} placeholder="https://cloud.example.test/remote.php/dav/files/libreds/sauvegardes" spellcheck="false" />
					{#if dField('url')}<span class="ferr">{dField('url')}</span>{/if}
				</label>
				<div class="g2">
					<label class="field">
						Utilisateur
						<input class="inp" bind:value={dCfg.username} autocomplete="off" spellcheck="false" />
						{#if dField('username')}<span class="ferr">{dField('username')}</span>{/if}
					</label>
					<label class="field">
						Mot de passe
						<input class="inp" type="password" bind:value={dPassword} autocomplete="new-password"
							placeholder={dEdit?.secret_set ? 'inchangé (jamais affiché)' : 'mot de passe d’application'} />
						{#if dField('password')}<span class="ferr">{dField('password')}</span>{/if}
					</label>
				</div>
			{/if}
			<span class="muted small">Les mots de passe et clés secrètes sont conservés chiffrés, jamais affichés ni écrits dans le journal d’audit.</span>
			{#if dError}<div class="alert error">{dError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (dOpen = false)}>Annuler</button>
				<button type="submit" class="btnp" disabled={busy || !dName.trim()}>{dEdit ? 'Enregistrer' : 'Ajouter'}</button>
			</div>
		</form>
	</Modal>
{/if}

{#if created}
	<Modal title={`Clé SSH de « ${created.name} »`} onclose={() => (created = null)}>
		<div class="stack">
			<p style="margin: 0">
				Ajoutez cette clé publique au fichier <code>~/.ssh/authorized_keys</code> du compte <b>{created.config.username}</b> sur
				<b>{created.config.host}</b>, puis testez la destination. La clé privée reste chiffrée dans LibreDS.
			</p>
			<pre class="json">{created.config.public_key}</pre>
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => copy('key', created?.config.public_key ?? '')}>{copied === 'key' ? 'Copiée' : 'Copier'}</button>
				<button type="button" class="btnp" onclick={() => (created = null)}>Fermer</button>
			</div>
		</div>
	</Modal>
{/if}

{#if detail}
	{@const r = detail}
	<Modal title={`Sauvegarde du ${formatDate(r.started_at ?? r.created_at)}`} onclose={() => (detail = null)}>
		<div class="stack small">
			{#if r.error}<div class="alert error">{r.error}</div>{/if}
			{#each r.warnings as w (w)}<div class="alert warn">{w}</div>{/each}
			{#if r.file_name}
				<div><span class="muted">Archive</span><br /><span class="mono">{r.file_name}</span> · {formatBytes(r.size)}</div>
				<div><span class="muted">SHA-256</span><br /><span class="mono hash">{r.sha256}</span></div>
				<div class="muted">{r.local_present ? 'Copie conservée sur ce serveur.' : 'Plus conservée sur ce serveur (rétention).'}</div>
			{/if}
			{#if r.checks.length}
				<div>
					<b>Vérifications avant chiffrement</b>
					<ul class="list">
						{#each r.checks as c (c.name)}
							<li><span class="chip {c.ok ? 'ok' : 'bad'}">{c.ok ? 'OK' : 'Échec'}</span> {checkNames[c.name] ?? c.name}{c.detail ? ` : ${c.detail}` : ''}</li>
						{/each}
					</ul>
				</div>
			{/if}
			{#if r.directory_state === 'failed' || r.directory_error}
				<div><b>Annuaire</b> ({r.directory_controller}) : {r.directory_error}</div>
			{/if}
			{#if r.destinations.length}
				<div>
					<b>Copies</b>
					<ul class="list">
						{#each r.destinations as d (d.id)}
							<li>
								<span class="chip {d.status === 'ok' ? 'ok' : 'bad'}">{d.status === 'ok' ? 'OK' : 'Échec'}</span>
								{d.name} ({kindLabel(d.kind)}){d.removed ? ` · ${d.removed} ancienne(s) supprimée(s)` : ''}
								{#if d.error}<div class="err-text">{d.error}</div>{/if}
							</li>
						{/each}
					</ul>
				</div>
			{/if}
			{#if r.restore_tested_at}
				<div><b>Restauration testée</b> le {formatDate(r.restore_tested_at)}{r.restore_tested_by ? ` par ${r.restore_tested_by}` : ''}.</div>
			{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btnp" onclick={() => (detail = null)}>Fermer</button>
			</div>
		</div>
	</Modal>
{/if}

<style>
	.title-row { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
	.title-row h1 { margin: 0; }
	.stats { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin-bottom: 16px; }
	.stat { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
	.stat b { font-size: 16px; overflow-wrap: anywhere; }
	.cols { display: flex; flex-wrap: wrap; gap: 16px; align-items: stretch; }
	.half { flex: 1 1 380px; min-width: 0; }
	.g2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
	.span2 { grid-column: 1 / -1; }
	.ferr { color: var(--danger); font-size: 12px; font-weight: 400; }
	.check { align-items: flex-start; gap: 8px; flex-wrap: nowrap; font-weight: 400; }
	.check input { margin-top: 3px; flex: none; }
	.keys { resize: vertical; font-size: 12px; }
	.section-head { display: flex; justify-content: space-between; align-items: center; margin: 22px 0 10px; }
	.section-head h2 { margin: 0; }
	.loc { overflow-wrap: anywhere; max-width: 340px; }
	.err-text { color: var(--danger); overflow-wrap: anywhere; }
	.hash { overflow-wrap: anywhere; font-size: 12px; }
	.list { list-style: none; margin: 6px 0 0; padding: 0; display: grid; gap: 6px; }
	tr.off td { opacity: .6; }
	.box { border: 1px solid var(--line); border-radius: 10px; padding: 10px 12px; display: grid; gap: 6px; }
	.box legend { font-weight: 600; font-size: 13px; padding: 0 4px; }
	@media (max-width: 900px) {
		.stats { grid-template-columns: repeat(2, minmax(0, 1fr)); }
	}
	@media (max-width: 560px) {
		.stats, .g2 { grid-template-columns: minmax(0, 1fr); }
	}
</style>
