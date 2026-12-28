<script lang="ts">
	import { onDestroy } from 'svelte';
	import { ApiError, api, type UpdateOverview, type UpdateRun } from '#lib/api.ts';
	import CodeInput from '#lib/components/CodeInput.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import Agents from './Agents.svelte';
	import { errorMessage, formatDate, relative } from '#lib/i18n.ts';
	import { can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';

	let data = $state<UpdateOverview | null>(null);
	let error = $state('');
	// The console restarts during its own update: the API is gone a moment.
	let unreachable = $state(false);
	let startVersion = '';
	const canInstall = $derived(can('updates.install'));
	const canCheck = $derived(can('settings.write'));

	async function load() {
		try {
			const d = await api<UpdateOverview>('GET', '/updates');
			if (!startVersion) startVersion = d.console.version;
			data = d;
			error = '';
			unreachable = false;
		} catch (e) {
			if (open?.target === 'console') unreachable = true;
			else error = errorMessage(e);
		}
	}
	$effect(() => {
		void load();
	});
	const open = $derived(data?.runs.find((r) => ['backup', 'pending', 'running'].includes(r.status)));
	let timer: ReturnType<typeof setInterval> | undefined;
	$effect(() => {
		clearInterval(timer);
		if (open || unreachable) timer = setInterval(load, 5000);
	});
	onDestroy(() => clearInterval(timer));
	// The console now runs another version: its pages changed too.
	const reload = $derived(!!data && !!startVersion && data.console.version !== startVersion);

	const blockedText: Record<string, string> = {
		no_update: 'à jour',
		updater_missing: 'service de mise à jour absent',
		update_in_progress: 'une mise à jour est en cours',
		console_outdated: 'mettez d’abord la console à jour',
		controller_current: 'à jour',
		local_controller: 'mis à jour avec la console',
		companion_outdated: 'compagnon antérieur à 0.18.0 : une mise à jour manuelle d’abord',
		controller_inactive: 'contrôleur inactif'
	};
	const statusChip: Record<UpdateRun['status'], { cls: string; text: string }> = {
		backup: { cls: 'warn', text: 'Sauvegarde…' },
		pending: { cls: 'warn', text: 'En attente du serveur' },
		running: { cls: 'warn', text: 'Installation…' },
		ok: { cls: 'ok', text: 'Terminée' },
		failed: { cls: 'bad', text: 'Échec' }
	};

	let checking = $state(false);
	async function check() {
		checking = true;
		try {
			data = await api<UpdateOverview>('POST', '/updates/check');
			toast(data.console.available ? `Version ${data.console.latest} disponible` : 'Aucune nouvelle version');
		} catch (e) {
			error = errorMessage(e);
		} finally {
			checking = false;
		}
	}

	// Confirmation, with a code of the second factor.
	interface Target { kind: 'console' | 'controller'; id?: string; hostname: string; from: string; to: string }
	let target = $state<Target | null>(null);
	let code = $state('');
	let skipBackup = $state(false);
	let mError = $state('');
	let busy = $state(false);
	function ask(t: Target) {
		target = t;
		code = '';
		skipBackup = false;
		mError = '';
	}
	async function install(e?: SubmitEvent) {
		e?.preventDefault();
		if (!target || busy || !code.trim()) return;
		const t = target;
		busy = true;
		mError = '';
		try {
			const body = { version: t.to, current_code: code.trim(), skip_backup: skipBackup };
			await api('POST', t.kind === 'console' ? '/updates/console' : `/updates/controllers/${t.id}`, body);
			target = null;
			toast(`Mise à jour de ${t.hostname} lancée`);
			await load();
		} catch (err) {
			mError =
				err instanceof ApiError && err.code === 'companion_outdated'
					? 'Le compagnon de ce contrôleur est antérieur à 0.18.0 : mettez-le à jour une fois sur le serveur (sudo apt update && sudo apt upgrade).'
					: err instanceof ApiError && err.code === 'backup_not_configured'
						? 'Aucune sauvegarde n’est configurée : configurez-les, ou cochez « Mettre à jour sans sauvegarde ».'
						: errorMessage(err);
			code = '';
		} finally {
			busy = false;
		}
	}

	let detail = $state<UpdateRun | null>(null);
	const duration = (r: UpdateRun) => {
		if (!r.started_at || !r.finished_at) return '';
		const s = Math.max(1, Math.round((new Date(r.finished_at).getTime() - new Date(r.started_at).getTime()) / 1000));
		return s < 60 ? `${s} s` : `${Math.floor(s / 60)} min ${s % 60} s`;
	};
	const pkgs = (r: UpdateRun) => Object.entries(r.packages ?? {}).sort(([a], [b]) => a.localeCompare(b));
</script>

<svelte:head><title>Mises à jour — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<div class="muted small">Administration / Mises à jour</div>
		<div class="title-row">
			<h1>Mises à jour</h1>
			{#if data?.console.available}<span class="chip warn">Version {data.console.latest} disponible</span>
			{:else if data?.console.latest}<span class="chip ok">À jour</span>{/if}
		</div>
		<p>
			Les paquets LibreDS de chaque serveur, mis à jour depuis le dépôt APT après une sauvegarde : d’abord la console, puis chaque contrôleur par
			son compagnon. Rien d’autre n’est installé ; une mise à jour à la fois.
		</p>
	</div>
	{#if canCheck && data && !data.console.disabled}
		<button type="button" class="btn" disabled={checking} onclick={check}>{checking ? 'Recherche…' : 'Rechercher maintenant'}</button>
	{/if}
</div>

{#if reload}
	<div class="alert ok row" style="justify-content: space-between">
		<span>La console est passée en version {data?.console.version}.</span>
		<button type="button" class="btn sm" onclick={() => location.reload()}>Recharger la page</button>
	</div>
{/if}
{#if unreachable}<div class="alert warn">La console redémarre avec sa nouvelle version… la page se met à jour d’elle-même.</div>{/if}
{#if error}<div class="alert error">{error}</div>{/if}

{#if data}
	{@const c = data.console}
	<section class="card pad">
		<div class="row" style="justify-content: space-between; flex-wrap: wrap; gap: 12px">
			<div>
				<h2 class="h">Console · {c.hostname || 'ce serveur'}</h2>
				<div class="small">
					Version installée <b>{c.version}</b>
					{#if c.latest} · publiée <b>{c.latest}</b>{/if}
				</div>
				<div class="muted small">
					{#if c.disabled}Vérification des mises à jour désactivée (<code>updates.check</code>)
					{:else if c.check_error}Vérification impossible : {c.check_error}
					{:else if c.checked_at}Vérifié {relative(c.checked_at)}{/if}
				</div>
				{#if !c.installer}
					<div class="small err-text">
						Le service de mise à jour n’est pas installé : <code>sudo systemctl enable --now libreds-update.path</code> (paquet libreds 0.18.0 ou plus
						récent).
					</div>
				{/if}
			</div>
			{#if canInstall && c.available}
				<button
					type="button"
					class="btnp"
					disabled={!!c.blocked}
					title={c.blocked ? blockedText[c.blocked] ?? c.blocked : ''}
					onclick={() => ask({ kind: 'console', hostname: c.hostname || 'la console', from: c.version, to: c.latest ?? '' })}
				>
					Mettre à jour en {c.latest}
				</button>
			{/if}
		</div>
		<p class="muted small" style="margin: 10px 0 0">
			{#if data.backup.reused}Sauvegarde réussie {relative(data.backup.last_ok)} : elle sera reprise.
			{:else if data.backup.configured}Une sauvegarde complète est faite avant l’installation.
			{:else}<span class="err-text">Aucune sauvegarde configurée</span> : <a href="/backups">configurez-les</a> avant de mettre à jour.{/if}
			Pendant la mise à jour de la console, la page reste ouverte : elle reprend quand la console a redémarré.
		</p>
	</section>

	<div class="section-head"><h2>Contrôleurs</h2></div>
	<section class="card">
		<div style="overflow-x: auto">
			<table class="t" style="min-width: 640px">
				<thead><tr><th>Contrôleur</th><th>Version</th><th>État</th><th></th></tr></thead>
				<tbody>
					{#each data.controllers as d (d.id)}
						<tr>
							<td><b>{d.hostname}</b> <span class="muted small">{d.role === 'primary' ? 'principal' : 'réplica'}</span></td>
							<td class="small">
								{d.console_version || d.companion_version || '—'}
								{#if d.companion_version && d.console_version && d.companion_version !== d.console_version}
									<div class="muted">compagnon {d.companion_version}</div>{/if}
							</td>
							<td class="small">
								{#if d.version_state === 'outdated'}<span class="chip warn">À mettre à jour</span>
								{:else if d.version_state === 'ahead'}<span class="chip warn">Plus récent que la console</span>
								{:else if d.version_state === 'current'}<span class="chip ok">À jour</span>{/if}
								{#if d.blocked && d.version_state !== 'current' && d.blocked !== 'controller_current' && d.blocked !== 'no_update'}
									<div class="muted">{blockedText[d.blocked] ?? d.blocked}</div>{/if}
							</td>
							<td style="text-align: right">
								{#if canInstall && d.version_state === 'outdated' && !d.local}
									<button
										type="button"
										class="btn sm"
										disabled={!!d.blocked}
										onclick={() => ask({ kind: 'controller', id: d.id, hostname: d.hostname, from: d.console_version || d.companion_version || '', to: data?.target_version ?? '' })}
										>Mettre à jour en {data.target_version}</button
									>
								{/if}
							</td>
						</tr>
					{:else}
						<tr><td colspan="4" class="muted small">Aucun contrôleur.</td></tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>
	{#if data.controllers.some((d) => d.blocked === 'companion_outdated')}
		<p class="muted small">
			Un compagnon antérieur à 0.18.0 ne sait pas encore se mettre à jour : une fois sur ce contrôleur,
			<code>sudo apt update && sudo apt upgrade</code>.
		</p>
	{/if}

	{#if can('devices.read')}<Agents />{/if}

	<div class="section-head"><h2>Historique</h2></div>
	<section class="card">
		<div style="overflow-x: auto">
			<table class="t" style="min-width: 760px">
				<thead><tr><th>Date</th><th>Serveur</th><th>Versions</th><th>Sauvegarde</th><th>État</th><th></th></tr></thead>
				<tbody>
					{#each data.runs as r (r.id)}
						{@const s = statusChip[r.status]}
						<tr>
							<td><b>{formatDate(r.created_at)}</b>{#if r.requested_by}<div class="muted small">{r.requested_by}</div>{/if}</td>
							<td>{r.hostname} <span class="muted small">{r.target === 'console' ? 'console' : 'contrôleur'}</span></td>
							<td class="small">{r.from_version || '?'} → <b>{r.version}</b></td>
							<td class="small">
								{#if r.backup_skipped}<span class="muted">sans sauvegarde</span>
								{:else if r.backup_run}<a href="/backups">n° {r.backup_run}</a>{:else}—{/if}
							</td>
							<td>
								<span class="chip {s.cls}">{s.text}</span>
								{#if r.status === 'ok' && duration(r)}<div class="muted small">en {duration(r)}</div>{/if}
								{#if r.status === 'failed' && r.error}<div class="small err-text">{r.error}</div>{/if}
							</td>
							<td style="text-align: right"><button type="button" class="lnk" onclick={() => (detail = r)}>Détails</button></td>
						</tr>
					{:else}
						<tr><td colspan="6" class="muted small">Aucune mise à jour lancée depuis la console.</td></tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>
{/if}

{#if target}
	{@const t = target}
	<Modal title={`Mettre à jour ${t.hostname}`} onclose={() => (target = null)}>
		<form class="stack" onsubmit={install}>
			<p class="small" style="margin: 0">
				Les paquets LibreDS de <b>{t.hostname}</b> passent de {t.from || '?'} à <b>{t.to}</b>
				{#if t.kind === 'console'}
					(console, SSO et contrôleur de ce serveur s’il y en a un). La console redémarre : quelques secondes sans réponse.
				{:else}
					, installés par son compagnon. Le service Samba n’est pas arrêté ; le compagnon redémarre.
				{/if}
			</p>
			{#if data?.backup.reused}<p class="small muted" style="margin: 0">La sauvegarde réussie {relative(data.backup.last_ok)} est reprise.</p>
			{:else if data?.backup.configured}<p class="small muted" style="margin: 0">Une sauvegarde est faite d’abord ; son échec annule la mise à jour.</p>
			{:else}
				<label class="check small"><input type="checkbox" bind:checked={skipBackup} /> Mettre à jour sans sauvegarde (aucune n’est configurée)</label>
			{/if}
			<p class="small" style="margin: 0">Confirmez avec un code de votre application d’authentification (ou un code de secours) :</p>
			<CodeInput bind:value={code} recovery autosubmit={false} disabled={busy} label="Code de vérification" />
			{#if mError}<div class="alert error">{mError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (target = null)}>Annuler</button>
				<button type="submit" class="btnp" disabled={busy || !code.trim() || (!data?.backup.configured && !skipBackup)}>Mettre à jour</button>
			</div>
		</form>
	</Modal>
{/if}

{#if detail}
	{@const r = detail}
	<Modal title={`Mise à jour de ${r.hostname}`} wide onclose={() => (detail = null)}>
		<div class="stack">
			<dl class="kv">
				<dt>Versions</dt><dd>{r.from_version || '?'} → {r.version}</dd>
				<dt>Demandée</dt><dd>{formatDate(r.created_at)}{r.requested_by ? ` par ${r.requested_by}` : ''}</dd>
				{#if r.started_at}<dt>Installation</dt><dd>{formatDate(r.started_at)}{r.finished_at ? ` → ${formatDate(r.finished_at)}` : ''}</dd>{/if}
				<dt>État</dt><dd><span class="chip {statusChip[r.status].cls}">{statusChip[r.status].text}</span></dd>
			</dl>
			{#if r.error}<div class="alert error">{r.error}</div>{/if}
			{#if pkgs(r).length}
				<div>
					<b class="small">Paquets</b>
					<ul class="small" style="margin: 4px 0 0">
						{#each pkgs(r) as [p, v] (p)}<li><code>{p}</code> {v}</li>{/each}
					</ul>
				</div>
			{/if}
			{#if r.output}
				<div>
					<b class="small">Fin du journal d’APT</b>
					<pre class="json out">{r.output}</pre>
				</div>
			{/if}
		</div>
	</Modal>
{/if}

<style>
	.pad { padding: 14px 16px; }
	.h { margin: 0 0 6px; font-size: 15px; }
	.err-text { color: var(--danger); }
	.check { display: flex; gap: 8px; align-items: center; }
	.kv { display: grid; grid-template-columns: max-content 1fr; gap: 6px 16px; margin: 0; font-size: 13px; }
	.kv dt { color: var(--muted); }
	.kv dd { margin: 0; }
	.out { max-height: 360px; overflow: auto; white-space: pre-wrap; font-size: 12px; }
</style>
