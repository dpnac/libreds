<script lang="ts">
	import { api, ApiError, type AuditEvent, type Controller, type SecurityScore, type SSOClient, type SSOSettings, type SystemInfo } from '#lib/api.ts';
	import { actionLabels, errorMessage, relative } from '#lib/i18n.ts';
	import { can } from '#lib/session.svelte.ts';

	let sys = $state<SystemInfo | null>(null);
	let recent = $state<AuditEvent[]>([]);
	let error = $state('');
	let controllers = $state<Controller[] | null>(null);
	// Single sign-on (Ory Hydra): null while unknown, 'none' without the module.
	let sso = $state<SSOSettings | 'none' | null>(null);
	let apps = $state<number | null>(null);
	let score = $state<SecurityScore | null>(null);

	$effect(() => {
		if (can('system.read')) {
			api<SystemInfo>('GET', '/system').then((r) => (sys = r)).catch((e) => (error = errorMessage(e)));
			api<SecurityScore>('GET', '/security-score')
				.then((r) => (score = r))
				.catch(() => (score = null));
			api<{ controllers: Controller[] }>('GET', '/controllers')
				.then((r) => (controllers = r.controllers))
				.catch(() => (controllers = null));
		}
		if (can('sso.read')) {
			api<SSOSettings>('GET', '/sso/settings')
				.then((r) => {
					sso = r;
					if (r.enabled)
						api<{ clients: SSOClient[] }>('GET', '/sso/clients')
							.then((c) => (apps = c.clients.filter((x) => x.kind !== 'service').length))
							.catch(() => {});
				})
				.catch((e) => (sso = e instanceof ApiError && e.code === 'sso_disabled' ? 'none' : null));
		}
		if (can('audit.read'))
			api<{ events: AuditEvent[] }>('GET', '/audit?limit=6')
				.then((r) => (recent = r.events))
				.catch((e) => (error = errorMessage(e)));
	});

	// Samba AD DC: from the controllers and their last health report.
	const samba = $derived.by(() => {
		const active = (controllers ?? []).filter((c) => c.status === 'active');
		if (!controllers) return { label: 'Inconnu', cls: '' };
		if (active.length === 0)
			return controllers.some((c) => c.status === 'installing') ? { label: 'Installation', cls: 'warn' } : { label: 'Non configuré', cls: '' };
		if (active.some((c) => c.health.samba_running === false)) return { label: 'Arrêté', cls: 'bad' };
		if (active.some((c) => (c.health.errors?.length ?? 0) > 0 || c.health.replication?.some((r) => !r.ok))) return { label: 'À vérifier', cls: 'warn' };
		return { label: 'Opérationnel', cls: 'ok' };
	});

	// Controllers whose packages are older than this console.
	const outdated = $derived((controllers ?? []).filter((c) => c.version_state === 'outdated').length);

	// Ory Hydra: from the SSO settings (installed, enabled, running).
	const hydra = $derived.by(() => {
		if (sso === null) return { label: 'Inconnu', cls: '' };
		if (sso === 'none') return { label: 'Indisponible', cls: '' };
		if (!sso.installed) return { label: 'Non installé', cls: '' };
		if (!sso.enabled) return { label: 'Désactivé', cls: '' };
		return sso.running ? { label: 'Opérationnel', cls: 'ok' } : { label: 'Arrêté', cls: 'bad' };
	});
	const hydraDetail = $derived.by(() => {
		const parts = ['OIDC / OAuth 2.0'];
		if (sso && sso !== 'none' && sso.enabled && sso.issuer) parts.push(sso.issuer.replace(/^https:\/\//, ''));
		if (apps !== null) parts.push(`${apps} application(s)`);
		return parts.join(' — ');
	});

	// Authorities LibreDS runs itself (no step-ca).
	const authorityCards = [
		{ key: 'internal', name: 'CA interne', detail: 'Certificats TLS de la console, des contrôleurs et de RADIUS', href: '/endpoints' },
		{ key: 'ssh', name: 'Autorité SSH', detail: 'Certificats SSH des utilisateurs et des serveurs', href: '/ssh' },
		{ key: 'smartcard', name: 'Autorité des cartes à puce', detail: 'Certificats de connexion PIV et fichiers .p12', href: '/smartcards' }
	];
	const authorityState = (a?: { active: boolean; not_after?: string }) => {
		if (!a) return { label: 'Inconnu', cls: '' };
		if (!a.active) return { label: 'Désactivée', cls: '' };
		if (a.not_after) {
			const days = (new Date(a.not_after).getTime() - Date.now()) / 86400000;
			if (days < 0) return { label: 'Expirée', cls: 'bad' };
			if (days < 90) return { label: 'Expire bientôt', cls: 'warn' };
		}
		return { label: 'Active', cls: 'ok' };
	};
	const until = (d?: string) => (d ? ` — jusqu’au ${new Date(d).toLocaleDateString('fr-FR')}` : '');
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
		<a class="card kpi" href={sys.update?.available || outdated ? '/updates' : '/monitoring'}
			><span class="muted small">Version</span><b>{sys.version}</b>{#if sys.update?.available}<span class="small upd"
					>Version {sys.update.latest} disponible</span
				>{:else if sys.update?.latest}<span class="muted small">à jour</span>{/if}{#if outdated}<span class="small upd"
					>{outdated} contrôleur(s) en retard</span
				>{/if}</a
		>
		<a class="card kpi" href="/monitoring"
			><span class="muted small">Base de données</span><b>PostgreSQL {sys.database.server_version.split(' ')[0]}</b>{#if sys.database.pending_migrations.length}<span
					class="small upd">{sys.database.pending_migrations.length} migration(s) en attente</span
				>{:else}<span class="muted small">à jour</span>{/if}</a
		>
		{#if score}
			{@const todo = score.checks.filter((c) => (c.status === 'fail' || c.status === 'partial') && !c.resolution).length}
			<a class="card kpi" href="/security-score"
				><span class="muted small">Score de sécurité</span><b class:bad={score.score < 50} class:mid={score.score >= 50 && score.score < 80}>{score.score} / 100</b><span
					class="muted small">{todo ? `${todo} action(s) recommandée(s)` : 'aucune action'}</span
				></a
			>
		{/if}
		<a class="card kpi" href="/monitoring"><span class="muted small">Tâches en attente</span><b>{(sys.tasks.pending ?? 0) + (sys.tasks.running ?? 0)}</b><span class="muted small">file PostgreSQL</span></a>
		<a class="card kpi" href="/monitoring?status=failed"
			><span class="muted small">Tâches en échec</span><b class:bad={(sys.tasks.failed ?? 0) > 0}>{sys.tasks.failed ?? 0}</b><span class="muted small"
				>{(sys.tasks.failed ?? 0) > 0 ? 'à examiner' : 'aucune'}</span
			></a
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
			<a class="mod" href="/controllers">
				<div class="row" style="justify-content: space-between"><b>Samba AD DC</b><span class="chip {samba.cls}">{samba.label}</span></div>
				<span class="muted small">Annuaire, Kerberos, DNS, GPO — {(controllers ?? []).filter((c) => c.status === 'active').length} contrôleur(s) actif(s)</span>
			</a>
			{#if can('sso.read')}
				<a class="mod" href="/sso">
					<div class="row" style="justify-content: space-between"><b>Ory Hydra</b><span class="chip {hydra.cls}">{hydra.label}</span></div>
					<span class="muted small">{hydraDetail}</span>
				</a>
			{/if}
			{#each authorityCards.filter((m) => sys?.authorities?.[m.key]) as m (m.key)}
				{@const a = sys?.authorities?.[m.key]}
				{@const st = authorityState(a)}
				<a class="mod" href={m.href}>
					<div class="row" style="justify-content: space-between"><b>{m.name}</b><span class="chip {st.cls}">{st.label}</span></div>
					<span class="muted small">{m.detail}{a?.active ? until(a.not_after) : ''}</span>
				</a>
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
	.kpi b.mid { color: var(--warn); }
	.kpi .upd { color: var(--warn); font-weight: 600; }
	.modules { display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: 12px; }
	.mod { border: 1px solid var(--border); border-radius: 10px; padding: 14px; display: flex; flex-direction: column; gap: 6px; }
	a.mod { color: inherit; text-decoration: none; }
	a.mod:hover { border-color: var(--link); }
	.act { padding: 11px 0; border-bottom: 1px solid var(--line); }
	.act:last-child { border-bottom: 0; }
</style>
