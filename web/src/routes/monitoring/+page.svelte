<script lang="ts">
	import { api, type SystemInfo, type Task } from '#lib/api.ts';
	import { errorMessage, formatDate } from '#lib/i18n.ts';
	import { can } from '#lib/session.svelte.ts';

	let sys = $state<SystemInfo | null>(null);
	let tasks = $state<Task[]>([]);
	let status = $state('');
	let error = $state('');

	const statusLabel: Record<string, [string, string]> = {
		pending: ['En attente', ''],
		running: ['En cours', 'accent'],
		done: ['Terminée', 'ok'],
		failed: ['Échec', 'bad']
	};

	$effect(() => {
		api<SystemInfo>('GET', '/system').then((r) => (sys = r)).catch((e) => (error = errorMessage(e)));
	});

	$effect(() => {
		if (!can('tasks.read')) return;
		const q = status ? `?status=${status}` : '';
		api<{ tasks: Task[] }>('GET', '/tasks' + q)
			.then((r) => (tasks = r.tasks))
			.catch((e) => (error = errorMessage(e)));
	});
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
			<dt>Version</dt><dd>{sys.version}</dd>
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
		<div style="overflow-x: auto">
			<table class="t">
				<thead><tr><th>#</th><th>Type</th><th>Statut</th><th>Tentatives</th><th>Prévue</th><th>Dernière erreur</th></tr></thead>
				<tbody>
					{#each tasks as t (t.id)}
						<tr>
							<td class="mono">{t.id}</td>
							<td class="mono">{t.kind}</td>
							<td><span class="chip {statusLabel[t.status][1]}">{statusLabel[t.status][0]}</span></td>
							<td>{t.attempts}/{t.max_attempts}</td>
							<td>{formatDate(t.finished_at ?? t.run_at)}</td>
							<td class="small" style="color: var(--danger)">{t.last_error ?? ''}</td>
						</tr>
					{:else}
						<tr><td colspan="6" class="muted">Aucune tâche.</td></tr>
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
