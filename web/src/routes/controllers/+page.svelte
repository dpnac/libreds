<script lang="ts">
	import { api, type Controller, type ControllerJob, type SystemInfo } from '#lib/api.ts';
	import { errorMessage, formatDate, relative } from '#lib/i18n.ts';
	import { auth, can } from '#lib/session.svelte.ts';
	import { fieldErrors } from '#lib/directory.ts';
	import { toast } from '#lib/toast.svelte.ts';
	import Modal from '#lib/components/Modal.svelte';
	import { onMount } from 'svelte';
	import { fingerprint } from '#lib/format.ts';

	let controllers = $state<Controller[]>([]);
	let adminPasswordAvailable = $state(false);
	let consoleFingerprint = $state('');
	let loaded = $state(false);
	let error = $state('');
	let busy = $state('');
	let enrollment = $state<{ id: string; token: string; expires_at: string; url: string; ca_sha256?: string } | null>(null);
	let adminPassword = $state<{ user: string; password: string; rotated?: boolean } | null>(null);
	let copied = $state('');

	const org = $derived(auth.session?.organization);
	const canWrite = $derived(can('settings.write'));
	const primary = $derived(controllers.find((c) => c.role === 'primary'));

	const statusLabel: Record<Controller['status'], [string, string]> = {
		planned: ['Prévu', ''],
		enrolled: ['Enrôlé', 'accent'],
		installing: ['Installation…', 'warn'],
		active: ['Actif', 'ok'],
		failed: ['Échec', 'bad']
	};
	const jobLabel: Record<string, string> = {
		provision: 'Création du domaine',
		join: 'Jonction au domaine',
		sysvol_source: 'Partage SYSVOL (rsync)',
		sysvol_target: 'Synchronisation SYSVOL',
		bind_address: 'Samba limité à l’adresse du contrôleur',
		console_certs: 'Certificats publics de la console',
		replicate: 'Réplication forcée',
		fsmo_transfer: 'Transfert des rôles FSMO'
	};
	const jobStatus: Record<ControllerJob['status'], [string, string]> = {
		pending: ['En attente', ''],
		running: ['En cours', 'warn'],
		done: ['Terminée', 'ok'],
		failed: ['Échec', 'bad']
	};

	async function load() {
		try {
			const r = await api<{ controllers: Controller[]; admin_password_available: boolean; console_ca_sha256?: string }>('GET', '/controllers');
			consoleFingerprint = r.console_ca_sha256 ?? '';
			controllers = r.controllers;
			adminPasswordAvailable = r.admin_password_available;
			error = '';
		} catch (e) {
			error = errorMessage(e);
		} finally {
			loaded = true;
		}
	}

	// Refresh quickly while something is moving. Mounted once: nothing in
	// here may be tracked, or every refresh would start a new loop.
	onMount(() => {
		let timer: ReturnType<typeof setTimeout>;
		let stopped = false;
		const tick = async () => {
			await load();
			if (stopped) return;
			const moving = controllers.some((c) => c.status === 'installing' || c.status === 'enrolled' || c.jobs.some((j) => j.status !== 'done' && j.status !== 'failed'));
			timer = setTimeout(tick, moving ? 3000 : 20000);
		};
		tick();
		api<SystemInfo>('GET', '/system')
			.then((r) => {
				channel = /-|dev/.test(r.version) ? 'test' : 'stable';
				consoleVersion = r.version;
			})
			.catch(() => {});
		return () => {
			stopped = true;
			clearTimeout(timer);
		};
	});

	async function newToken(c: Controller) {
		busy = c.id;
		try {
			const r = await api<{ token: string; expires_at: string; url: string; ca_sha256?: string }>('POST', `/controllers/${c.id}/enrollment`);
			enrollment = { id: c.id, ...r, url: r.url || location.origin };
			await load();
		} catch (e) {
			error = errorMessage(e);
		} finally {
			busy = '';
		}
	}

	async function install(c: Controller) {
		const what = c.role === 'primary'
			? `Créer le domaine ${org?.ad_domain ?? ''} sur ${c.hostname} ? samba-tool domain provision sera lancé sur cette machine.`
			: `Joindre ${c.hostname} au domaine ${org?.ad_domain ?? ''} comme réplica ?`;
		if (!confirm(what)) return;
		busy = c.id;
		try {
			await api('POST', `/controllers/${c.id}/install`);
			await load();
		} catch (e) {
			error = errorMessage(e);
		} finally {
			busy = '';
		}
	}

	async function revealAdmin() {
		if (!confirm('Le mot de passe ne sera affiché qu’une seule fois, puis effacé de LibreDS. Continuer ?')) return;
		try {
			adminPassword = await api<{ user: string; password: string }>('POST', '/directory/admin-password');
			adminPasswordAvailable = false;
		} catch (e) {
			error = errorMessage(e);
		}
	}

	async function rotateAdmin() {
		if (
			!confirm(
				'Le compte Administrator du domaine reçoit un nouveau mot de passe, affiché une seule fois ; l’ancien cesse de fonctionner immédiatement. Continuer ?'
			)
		)
			return;
		busy = 'rotate';
		try {
			const r = await api<{ user: string; password: string }>('POST', '/directory/admin-password/rotate');
			adminPassword = { ...r, rotated: true };
			adminPasswordAvailable = false;
			toast('Mot de passe Administrator renouvelé.');
		} catch (e) {
			error = errorMessage(e);
		} finally {
			busy = '';
		}
	}

	async function copy(text: string, what: string) {
		try {
			await navigator.clipboard.writeText(text);
			copied = what;
			setTimeout(() => (copied = ''), 2000);
		} catch {
			copied = '';
		}
	}

	// A loopback URL works only when the controller is this very machine.
	const loopback = (url: string) => /^https?:\/\/(localhost|127\.[0-9.]+|\[::1\])(:|\/|$)/.test(url);

	// ------------------------------------------------------------ replicas
	let adding = $state(false);
	let aHost = $state('');
	let aAddr = $state('');
	let aError = $state('');
	let aBusy = $state(false);

	function openAdd() {
		aHost = aAddr = aError = '';
		adding = true;
	}

	async function add(e: SubmitEvent) {
		e.preventDefault();
		if (!aHost.trim() || !aAddr.trim()) {
			aError = 'Nom d’hôte et adresse IP sont obligatoires.';
			return;
		}
		aBusy = true;
		try {
			const c = await api<Controller>('POST', '/controllers', { hostname: aHost, address: aAddr });
			adding = false;
			toast(`Réplica ${c.hostname} ajouté : installez le compagnon puis enrôlez-le.`);
			await load();
		} catch (err) {
			aError = fieldErrors(err) || errorMessage(err);
		} finally {
			aBusy = false;
		}
	}

	async function remove(c: Controller) {
		const extra = c.status === 'failed' ? ' Si la jonction a échoué en cours de route, nettoyez aussi le domaine (samba-tool domain demote --remove-other-dead-server).' : '';
		if (!confirm(`Retirer ${c.hostname} de LibreDS ? Son compagnon ne pourra plus se connecter.${extra}`)) return;
		busy = c.id;
		try {
			await api('DELETE', `/controllers/${c.id}`);
			if (enrollment?.id === c.id) enrollment = null;
			toast(`${c.hostname} retiré`);
			await load();
		} catch (err) {
			error = errorMessage(err);
		} finally {
			busy = '';
		}
	}

	// With automatic TLS the companion pins the console's internal CA.
	function enrollCommand(e: { url: string; token: string; ca_sha256?: string }) {
		const pin = e.ca_sha256 && e.url.startsWith('https://') ? ` \\\n  --ca-sha256 ${e.ca_sha256}` : '';
		return `sudo libreds-dc enroll --url ${e.url} --token ${e.token}${pin}\nsudo systemctl enable --now libreds-dc`;
	}

	// Release candidates are published in the test channel only: the
	// companion must come from the same channel as this server.
	let channel = $state('stable');
	let consoleVersion = $state('');
	const aptCommands = $derived(`sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://libreds.dpnac.fr/key.asc | sudo tee /etc/apt/keyrings/libreds.asc > /dev/null
sudo tee /etc/apt/sources.list.d/libreds.sources > /dev/null <<'EOF'
Types: deb
URIs: https://libreds.dpnac.fr/apt
Suites: trixie
Components: ${channel}
Signed-By: /etc/apt/keyrings/libreds.asc
EOF
sudo apt update && sudo apt install libreds-dc`);
</script>

<svelte:head><title>Contrôleurs de domaine — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<h1>Contrôleurs de domaine</h1>
		<p>
			Samba AD{#if org}{' · '}domaine <b>{org.ad_domain}</b> · royaume <b>{org.realm}</b> · NetBIOS <b>{org.netbios_name}</b>{/if}.
			Chaque contrôleur exécute le compagnon <code>libreds-dc</code>, qui reçoit ses tâches de la console.
		</p>
	</div>
	{#if canWrite && primary}
		<div class="row"><button type="button" class="btnp" onclick={openAdd}>+ Ajouter un réplica</button></div>
	{/if}
</div>

{#if error}<div class="alert error">{error}</div>{/if}

{#if adminPasswordAvailable && canWrite}
	<div class="alert warn row" style="justify-content: space-between">
		<span>Le mot de passe du compte <b>Administrator</b> du domaine peut être affiché <b>une seule fois</b>. Conservez-le dans un coffre-fort : c’est l’accès de secours au domaine.</span>
		<button class="btn sm" onclick={revealAdmin}>Afficher le mot de passe</button>
	</div>
{:else if canWrite && primary?.status === 'active'}
	<section class="card pad row admin-acc">
		<span class="small"
			>Compte <b>Administrator</b> du domaine : l’accès de secours si LibreDS ne fonctionne plus. Son mot de passe a été exposé ou doit changer ?</span
		>
		<button class="btn sm" disabled={busy === 'rotate'} onclick={rotateAdmin}>Renouveler le mot de passe</button>
	</section>
{/if}

{#if canWrite && primary}
	<details class="card pad join">
		<summary>Ajouter un réplica depuis sa propre console</summary>
		<p class="small">
			Installez LibreDS sur la nouvelle machine, ouvrez sa console et choisissez « Rejoindre un domaine existant ». Elle s’enregistre ici avec
			votre identifiant, votre mot de passe et un code de double authentification ; le réplica s’installe ensuite tout seul, et sa console
			affiche et modifie les mêmes données que celle-ci.
		</p>
		{#if consoleFingerprint}
			<div class="small muted">Empreinte à comparer dans l’assistant du réplica :</div>
			<div class="mono fp">{fingerprint(consoleFingerprint)}</div>
		{/if}
	</details>
{/if}

{#if loaded && controllers.length === 0}
	<section class="card pad muted">Aucun contrôleur n’est déclaré.</section>
{/if}

{#each controllers as c (c.id)}
	{@const [label, cls] = statusLabel[c.status]}
	<section class="card dc">
		<header class="dc-head">
			<div>
				<h2>{c.hostname}<span class="muted mono small">{' · '}{c.address}</span>{#if c.seen_address}<span
							class="muted small"
							title="Le compagnon joint la console depuis cette adresse (NAT) : elle est aussi autorisée pour SYSVOL.">{' · vu depuis '}<span class="mono">{c.seen_address}</span></span
						>{/if}</h2>
				<div class="small muted">{c.role === 'primary' ? 'Contrôleur principal' : 'Réplica'}{c.health.fsmo?.includes('PdcEmulationMaster') ? ' · rôles FSMO' : ''}</div>
			</div>
			<span class="chip {cls}">{label}</span>
		</header>

		<div class="dc-body">
			{#if c.status === 'planned' || (c.status === 'failed' && !c.enrolled_at)}
				<ol class="steps">
					<li><span>Installez Debian 13 sur une machine nommée <code>{c.hostname}</code>, d’adresse IP fixe <code>{c.address}</code>.</span></li>
					<li>
						Ajoutez le dépôt LibreDS et installez le compagnon :
						<pre class="json cmd">{aptCommands}</pre>
						<button class="lnk small" onclick={() => copy(aptCommands, 'apt-' + c.id)}>{copied === 'apt-' + c.id ? 'Copié' : 'Copier'}</button>
					</li>
					<li>
						Enrôlez la machine avec un jeton à usage unique (valable 24 h) :
						{#if enrollment?.id === c.id}
							<pre class="json cmd">{enrollCommand(enrollment)}</pre>
							<div class="row small">
								<button class="lnk" onclick={() => enrollment && copy(enrollCommand(enrollment), 'tok-' + c.id)}>{copied === 'tok-' + c.id ? 'Copié' : 'Copier'}</button>
								<span class="muted">· expire le {formatDate(enrollment.expires_at)} · affiché une seule fois</span>
							</div>
							{#if enrollment && loopback(enrollment.url)}<div class="alert warn small">Cette adresse ne désigne la console que depuis la machine qui l’héberge. Si {c.hostname} est une autre machine, remplacez-la par une adresse de la console joignable depuis {c.hostname}, ou renseignez <code>http.public_url</code> (et <code>http.listen</code>) dans <code>/etc/libreds/libreds.yaml</code>.</div>{/if}
						{:else if canWrite}
							<div><button class="btn sm" disabled={busy === c.id} onclick={() => newToken(c)}>Générer un jeton d’enrôlement</button></div>
							{#if c.enroll_expires_at}<div class="small muted">Un jeton est déjà valide jusqu’au {formatDate(c.enroll_expires_at)} ; en générer un nouveau le remplace.</div>{/if}
						{/if}
					</li>
				</ol>
			{:else}
				<dl class="kv small">
					<dt>Système</dt><dd>{c.facts.os || '—'}{c.facts.arch ? ` (${c.facts.arch})` : ''}</dd>
					<dt>Samba</dt><dd>{c.health.samba_version || c.facts.samba_version || '—'}{#if c.status === 'active'}{' · '}{c.health.samba_running ? 'service actif' : 'service arrêté'}{/if}</dd>
					<dt>Version</dt>
					<dd>
						<div class="row" style="gap: 8px; flex-wrap: wrap">
							<span>libreds-dc {c.facts.companion_version || '?'}{#if c.facts.console_version}{' · '}libreds {c.facts.console_version}{/if}</span>
							{#if c.version_state === 'current'}<span class="chip ok">À jour</span>
							{:else if c.version_state === 'outdated'}<span class="chip warn">En retard sur la console {consoleVersion}</span>
							{:else if c.version_state === 'ahead'}<span class="chip warn">Plus récent que la console {consoleVersion}</span>{/if}
						</div>
						{#if c.version_state === 'outdated'}<div class="muted"><a href="/updates">Mettre à jour depuis la console</a>, ou sur {c.hostname} : <span class="mono">sudo apt update && sudo apt upgrade</span></div>
						{:else if c.version_state === 'ahead'}<div class="muted">Mettez à jour le contrôleur principal (et sa console) : <span class="mono">sudo apt update && sudo apt upgrade</span></div>{/if}
					</dd>
					<dt>Compagnon</dt><dd>vu {relative(c.last_seen_at)}{#if c.health.checked_at}{' · '}état vérifié {relative(c.health.checked_at)}{/if}</dd>
					{#if c.health.fsmo?.length}<dt>Rôles FSMO</dt><dd>{c.health.fsmo.length} : {c.health.fsmo.join(', ')}</dd>{/if}
					{#if c.status === 'active' && c.role === 'replica' || c.health.replication?.length}
						<dt>Réplication</dt>
						<dd>
							{#each c.health.replication ?? [] as l, i (i)}
								<div><span class="chip {l.pending ? 'warn' : l.ok ? 'ok' : 'bad'}">{l.pending ? 'En attente' : l.ok ? 'OK' : 'Échec'}</span> {l.partner} → {c.hostname} · <span class="muted">{l.naming_context}</span> · {l.pending ? 'pas encore répliqué' : l.ok ? relative(l.last_success) : l.error}</div>
							{:else}
								<span class="muted">aucun lien pour l’instant</span>
							{/each}
						</dd>
					{/if}
					{#if c.health.sysvol}
						<dt>SYSVOL (rsync)</dt>
						<dd><span class="chip {c.health.sysvol.ok ? 'ok' : 'bad'}">{c.health.sysvol.ok ? 'OK' : 'Échec'}</span>
							{c.health.sysvol.role === 'source' ? 'partagé vers les réplicas' : `copié depuis ${primary?.hostname ?? 'le principal'} · ${relative(c.health.sysvol.last_sync)}`}
							{#if c.health.sysvol.error}<span class="danger"> · {c.health.sysvol.error}</span>{/if}
						</dd>
					{/if}
				</dl>
				{#each c.health.errors ?? [] as e, i (i)}<div class="alert warn small">{e}</div>{/each}
				{#if c.status === 'failed' && c.error}<div class="alert error small">{c.error}</div>{/if}

				{#if canWrite && (c.status === 'enrolled' || c.status === 'failed')}
					{@const blocked = c.role === 'replica' && primary?.status !== 'active'}
					<div class="row">
						<button class="btnp" disabled={busy === c.id || blocked} onclick={() => install(c)}>
							{c.status === 'failed' ? 'Réessayer' : c.role === 'primary' ? 'Créer le domaine' : 'Joindre le domaine'}
						</button>
						<button class="btn sm" disabled={busy === c.id} onclick={() => newToken(c)}>Nouveau jeton d’enrôlement</button>
						{#if blocked}<span class="small muted">Installez d’abord le contrôleur principal.</span>{/if}
					</div>
					{#if enrollment?.id === c.id}
						<pre class="json cmd">{enrollCommand(enrollment)}</pre>
						{#if enrollment && loopback(enrollment.url)}<div class="alert warn small">Cette adresse ne désigne la console que depuis la machine qui l’héberge. Si {c.hostname} est une autre machine, remplacez-la par une adresse de la console joignable depuis {c.hostname}, ou renseignez <code>http.public_url</code> (et <code>http.listen</code>) dans <code>/etc/libreds/libreds.yaml</code>.</div>{/if}
					{/if}
				{:else if c.status === 'installing'}
					<div class="alert info small">Installation en cours sur {c.hostname}… Le journal ci-dessous se met à jour automatiquement.</div>
				{/if}
			{/if}

			{#if canWrite && c.role === 'replica' && (c.status === 'planned' || c.status === 'enrolled' || c.status === 'failed')}
				<div><button type="button" class="btn sm danger" disabled={busy === c.id} onclick={() => remove(c)}>Retirer ce contrôleur</button></div>
			{/if}

			{#if c.jobs.length}
				<details class="jobs" open={c.status === 'installing' || c.status === 'failed'}>
					<summary class="small">Tâches ({c.jobs.length})</summary>
					{#each c.jobs as j (j.id)}
						<details class="job">
							<summary>
								<span class="chip {jobStatus[j.status][1]}">{jobStatus[j.status][0]}</span>
								{jobLabel[j.kind] ?? j.kind}
								<span class="muted small">· {formatDate(j.finished_at ?? j.started_at ?? j.created_at)}</span>
							</summary>
							{#if j.error}<div class="alert error small">{j.error}</div>{/if}
							<pre class="json">{j.output || 'Pas encore de journal.'}</pre>
						</details>
					{/each}
				</details>
			{/if}
		</div>
	</section>
{/each}

{#if adding}
	<Modal title="Ajouter un contrôleur réplica" onclose={() => (adding = false)}>
		<form class="stack" onsubmit={add}>
			<p class="muted small" style="margin: 0">Le réplica rejoint le domaine {org?.ad_domain ?? ''} une fois le contrôleur principal actif. Il héberge une copie de l’annuaire, du DNS et de SYSVOL.</p>
			<label class="field">Nom d’hôte<input class="inp mono" bind:value={aHost} placeholder="dc2" autocomplete="off" oninput={() => (aError = '')} /></label>
			<label class="field">Adresse IP fixe<input class="inp mono" bind:value={aAddr} placeholder="192.168.1.11" autocomplete="off" oninput={() => (aError = '')} /></label>
			{#if aError}<div class="alert error">{aError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (adding = false)}>Annuler</button>
				<button type="submit" class="btnp" disabled={aBusy}>Ajouter</button>
			</div>
		</form>
	</Modal>
{/if}

{#if adminPassword}
	<Modal title="Mot de passe du compte Administrator" onclose={() => (adminPassword = null)}>
		<div class="stack">
			<div class="alert warn small">
				{adminPassword.rotated
					? 'Nouveau mot de passe, affiché une seule fois : LibreDS ne le conserve pas et l’ancien ne fonctionne plus. Rangez-le dans un coffre-fort.'
					: 'Affiché une seule fois : LibreDS vient de l’effacer. Rangez-le dans un coffre-fort.'}
			</div>
			<dl class="kv">
				<dt>Compte</dt><dd class="mono">{org?.netbios_name ?? ''}\{adminPassword.user}</dd>
				<dt>Mot de passe</dt><dd class="mono">{adminPassword.password}</dd>
			</dl>
			<div class="row">
				<button class="btn" onclick={() => adminPassword && copy(adminPassword.password, 'admin')}>{copied === 'admin' ? 'Copié' : 'Copier'}</button>
			</div>
		</div>
	</Modal>
{/if}

<style>
	.admin-acc { justify-content: space-between; gap: 12px; }
	.join summary { cursor: pointer; font-weight: 600; font-size: 14px; }
	.join p { margin: 10px 0; }
	.fp { font-weight: 600; font-size: 13px; letter-spacing: .04em; word-break: break-word; margin-top: 4px; }
	.dc { overflow: hidden; }
	.dc-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; padding: 16px 20px; border-bottom: 1px solid var(--line); }
	.dc-body { padding: 16px 20px; display: flex; flex-direction: column; gap: 12px; }
	.steps { margin: 0; padding-left: 20px; display: flex; flex-direction: column; gap: 12px; font-size: 14px; }
	.steps li { display: flex; flex-direction: column; gap: 6px; }
	.cmd { max-height: none; }
	.kv { display: grid; grid-template-columns: max-content 1fr; gap: 8px 20px; margin: 0; }
	.kv dt { color: var(--muted); }
	.kv dd { margin: 0; display: flex; flex-direction: column; gap: 4px; }
	.jobs > summary, .job > summary { cursor: pointer; }
	.job { margin-top: 8px; display: flex; flex-direction: column; gap: 6px; }
	.job > summary { display: flex; gap: 8px; align-items: center; font-size: 14px; }
	.job pre { margin-top: 6px; max-height: 360px; }
	.danger { color: var(--danger); }
	@media (max-width: 760px) { .kv { grid-template-columns: 1fr; } .kv dt { margin-top: 6px; } }
</style>
