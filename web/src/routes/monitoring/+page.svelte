<script lang="ts">
	import { page } from '$app/state';
	import { api, type SystemInfo, type Task } from '#lib/api.ts';
	import { errorMessage, formatDate } from '#lib/i18n.ts';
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
</script>

<svelte:head><title>Supervision — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<h1>Supervision</h1>
		<p>État du serveur LibreDS, de sa base et de la file de tâches.</p>
	</div>
</div>

{#if error}<div class="alert error">{error}</div>{/if}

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
	.kv dd { margin: 0; }
</style>
