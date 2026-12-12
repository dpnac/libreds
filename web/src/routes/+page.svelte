<script lang="ts">
	import { api, type AuditEvent, type SystemInfo } from '#lib/api.ts';
	import { actionLabels, errorMessage, relative } from '#lib/i18n.ts';
	import { can } from '#lib/session.svelte.ts';

	let sys = $state<SystemInfo | null>(null);
	let recent = $state<AuditEvent[]>([]);
	let error = $state('');

	$effect(() => {
		if (can('system.read')) api<SystemInfo>('GET', '/system').then((r) => (sys = r)).catch((e) => (error = errorMessage(e)));
		if (can('audit.read'))
			api<{ events: AuditEvent[] }>('GET', '/audit?limit=6')
				.then((r) => (recent = r.events))
				.catch((e) => (error = errorMessage(e)));
	});

	// Building blocks LibreDS drives; connectors arrive with later phases.
	const modules = [
		{ name: 'Samba AD DC', detail: 'Annuaire, Kerberos, DNS, GPO', phase: 2 },
		{ name: 'Ory Hydra', detail: 'OIDC / OAuth 2.0', phase: 3 },
		{ name: 'step-ca', detail: 'Certificats machines, LDAPS', phase: 4 },
		{ name: 'NetBird', detail: 'Réseau overlay', phase: 4 }
	];
</script>

<svelte:head><title>Vue d’ensemble — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<h1>Vue d’ensemble</h1>
		<p>État de l’instance, des modules connectés et de l’activité récente.</p>
	</div>
</div>

{#if error}<div class="alert error">{error}</div>{/if}

{#if sys}
	<div class="grid-kpi">
		<a class="card kpi" href="/monitoring"><span class="muted small">Version</span><b>{sys.version}</b><span class="muted small">démarrée {relative(sys.started_at)}</span></a>
		<a class="card kpi" href="/monitoring"
			><span class="muted small">Base de données</span><b>PostgreSQL {sys.database.server_version.split(' ')[0]}</b><span class="muted small"
				>{sys.database.applied_migrations} migration(s) appliquée(s)</span
			></a
		>
		<a class="card kpi" href="/monitoring"><span class="muted small">Tâches en attente</span><b>{(sys.tasks.pending ?? 0) + (sys.tasks.running ?? 0)}</b><span class="muted small">file PostgreSQL</span></a>
		<a class="card kpi" href="/monitoring"
			><span class="muted small">Tâches en échec</span><b class:bad={(sys.tasks.failed ?? 0) > 0}>{sys.tasks.failed ?? 0}</b><span class="muted small">à examiner</span></a
		>
	</div>
{/if}

<div class="row" style="gap: 24px; align-items: flex-start">
	<section class="card pad" style="flex: 3 1 480px; min-width: 0">
		<h2 style="margin-bottom: 14px">État des modules</h2>
		<div class="modules">
			<div class="mod">
				<div class="row" style="justify-content: space-between"><b>PostgreSQL</b><span class="chip ok">Opérationnel</span></div>
				<span class="muted small">État LibreDS et file de tâches</span>
			</div>
			{#each modules as m (m.name)}
				<div class="mod">
					<div class="row" style="justify-content: space-between"><b>{m.name}</b><span class="chip">Non configuré</span></div>
					<span class="muted small">{m.detail} — phase {m.phase}</span>
				</div>
			{/each}
		</div>
	</section>
	{#if can('audit.read')}
		<section class="card pad" style="flex: 2 1 320px; min-width: 0">
			<div class="row" style="justify-content: space-between; margin-bottom: 6px">
				<h2>Activité récente</h2>
				<a href="/audit" class="small">Journal d’audit</a>
			</div>
			{#each recent as a (a.id)}
				<div class="act">
					<div>
						<b>{actionLabels[a.action] ?? a.action}</b>
						{#if a.target_name}· {a.target_name}{/if}
						{#if a.outcome === 'failure'}<span class="chip bad">Échec</span>{/if}
					</div>
					<div class="muted" style="font-size: 12px">{a.actor_name} · {relative(a.occurred_at)}</div>
				</div>
			{:else}
				<p class="muted">Aucune activité.</p>
			{/each}
		</section>
	{/if}
</div>

<style>
	.kpi { display: flex; flex-direction: column; gap: 4px; padding: 18px; text-decoration: none; color: var(--text); }
	.kpi b { font-size: 24px; }
	.kpi b.bad { color: var(--danger); }
	.modules { display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: 12px; }
	.mod { border: 1px solid var(--border); border-radius: 10px; padding: 14px; display: flex; flex-direction: column; gap: 6px; }
	.act { padding: 11px 0; border-bottom: 1px solid var(--line); }
	.act:last-child { border-bottom: 0; }
</style>
