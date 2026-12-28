<script lang="ts">
	import { onMount } from 'svelte';
	import { api, type AgentUpdates, type Device, type DeviceSettings, type DeviceToken, type DirOU, type SystemInfo } from '#lib/api.ts';
	import { formatDate, relative } from '#lib/i18n.ts';
	import { auth, can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';
	import { dirErrorText, ouPath, baseDN } from '#lib/directory.ts';
	import Modal from '#lib/components/Modal.svelte';

	let devices = $state<Device[] | null>(null);
	let tokens = $state<DeviceToken[]>([]);
	let settings = $state<DeviceSettings | null>(null);
	// The console's version and installer: is each agent up to date?
	let agents = $state<AgentUpdates | null>(null);
	const org = $derived(auth.session?.organization);
	let error = $state('');

	const canWrite = $derived(can('devices.write'));
	const canPolicies = $derived(can('policies.write'));

	async function load() {
		error = '';
		try {
			const [d, t, s] = await Promise.all([
				api<{ devices: Device[] | null }>('GET', '/devices'),
				api<{ tokens: DeviceToken[] | null }>('GET', '/devices/tokens'),
				api<DeviceSettings>('GET', '/devices/settings')
			]);
			devices = d.devices ?? [];
			api<AgentUpdates>('GET', '/agent-updates')
				.then((a) => (agents = a))
				.catch(() => {});
			tokens = t.tokens ?? [];
			settings = s;
		} catch (err) {
			error = dirErrorText(err);
		}
	}

	// Release candidates are published in the test channel only.
	let channel = $state('stable');
	onMount(() => {
		load();
		api<SystemInfo>('GET', '/system')
			.then((r) => (channel = /-|dev/.test(r.version) ? 'test' : 'stable'))
			.catch(() => {});
		const timer = setInterval(load, 30000);
		return () => clearInterval(timer);
	});

	function deviceState(d: Device): [string, string, string] {
		// winagent.ErrRestartRequired: the join completes at the next start.
		if (d.last_error?.startsWith('redémarrage requis')) return ['À redémarrer', 'warn', 'Redémarrez l’ordinateur pour terminer la jonction au domaine ; les règles s’appliquent ensuite.'];
		if (d.last_error) return ['Erreur', 'bad', d.last_error];
		if (!d.joined) return ['Jonction non terminée', 'warn', 'L’ordinateur est inscrit mais la commande join ne s’est pas terminée : relancez-la sur l’ordinateur (elle reprend sans jeton) et lisez son message.'];
		if (!d.last_seen_at || Date.now() - new Date(d.last_seen_at).getTime() > 10 * 60000) return ['Injoignable', 'warn', 'L’agent ne s’est pas manifesté depuis plus de 10 minutes.'];
		if (!d.up_to_date) return ['En attente', 'warn', 'Les dernières règles seront appliquées à la prochaine synchronisation (une minute au plus).'];
		return ['Appliquées', 'ok', 'Les règles actuelles sont appliquées.'];
	}

	// The agent against the console's version (GET /devices: update).
	function agentState(d: Device): [string, string, string] {
		const u = d.update;
		const target = agents?.version ?? '';
		if (u?.state === 'sent' || u?.state === 'running') return ['Mise à jour en cours', 'warn', `Installation de la version ${u.version ?? target}.`];
		if (u?.state === 'failed') return ['Mise à jour en échec', 'bad', u.error ?? ''];
		switch (u?.version_state) {
			case 'current':
				return ['À jour', 'ok', `Même version que la console (${target}).`];
			case 'outdated':
				return u.supported
					? ['À mettre à jour', 'warn', `Version ${target} disponible : installée par la page Mises à jour (agents des ordinateurs).`]
					: ['À mettre à jour', 'warn', `Version ${target} disponible. Agent antérieur à 0.23.0 : une mise à jour à la main d’abord, ensuite il se met à jour seul.`];
			case 'ahead':
				return ['Plus récent', 'warn', 'L’agent est plus récent que la console : mettez la console à jour.'];
		}
		return ['Inconnu', '', 'Version de l’agent ou de la console inconnue (version de développement).'];
	}
	const outdatedAgents = $derived((devices ?? []).filter((d) => d.update?.version_state === 'outdated').length);

	// Updating an agent by hand: the commands for that computer.
	let manual = $state<Device | null>(null);
	const linuxUpdate = 'sudo apt update && sudo apt install --only-upgrade libreds-agent libreds-cli';
	const windowsUpdate = $derived.by(() => {
		const w = agents?.windows;
		if (!w) return '';
		return `& {
$ErrorActionPreference = 'Stop'
$msi = "$env:TEMP\\libreds-agent.msi"
curl.exe -k -f -sS -o $msi ${psQuote(w.msi_url)}
if ($LASTEXITCODE -ne 0) { throw "Téléchargement de l'installateur impossible (curl : code $LASTEXITCODE)" }
if ((Get-FileHash $msi -Algorithm SHA256).Hash -ne ${psQuote(w.msi_sha256)}) { throw 'Installateur altéré : empreinte SHA-256 différente' }
$p = Start-Process msiexec.exe -ArgumentList '/i', ('"' + $msi + '"'), '/qn', '/norestart' -Wait -PassThru
if ($p.ExitCode -notin 0, 3010) { throw "msiexec : code $($p.ExitCode)" }
& "$env:ProgramFiles\\LibreDS\\libreds-agent.exe" status
}`;
	});

	async function saveShortNames(v: boolean) {
		try {
			settings = await api<DeviceSettings>('PUT', '/devices/settings', { short_names: v });
			toast(v ? 'Noms courts activés sur les serveurs' : 'Noms complets (nom@domaine) sur les serveurs');
		} catch (err) {
			error = dirErrorText(err);
			await load();
		}
	}

	async function remove(d: Device) {
		if (!window.confirm(`Supprimer ${d.name} ? Son compte d’ordinateur est supprimé de l’annuaire : plus aucun compte du domaine ne pourra s’y connecter.`)) return;
		try {
			await api('DELETE', `/devices/${d.id}`);
			toast(`${d.name} supprimé`);
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}

	// ------------------------------------------------------- tokens
	let tOpen = $state(false);
	let tName = $state('');
	let tHours = $state(24);
	let tUses = $state(1);
	let tOU = $state('');
	let tNotify = $state(false);
	let tEmail = $state('');
	let smtpReady = $state<boolean | null>(null);
	let tError = $state('');
	let ous = $state<DirOU[]>([]);
	type WindowsInstaller = { msi_url: string; msi_sha256: string };
	let created = $state<{ name: string; value: string; url: string; ca_sha256?: string; dns?: string; windows?: WindowsInstaller } | null>(null);
	let copied = $state('');
	let platform = $state<'linux' | 'windows'>('linux');

	async function openToken() {
		tName = '';
		tHours = 24;
		tUses = 1;
		tOU = '';
		tNotify = false;
		tEmail = auth.session?.account.email ?? '';
		tError = '';
		tOpen = true;
		if (can('system.read') && smtpReady === null) {
			api<{ configured: boolean }>('GET', '/smtp')
				.then((r) => (smtpReady = r.configured))
				.catch(() => {});
		}
		if (can('users.read') && ous.length === 0) {
			api<{ ous: DirOU[] | null }>('GET', '/ous')
				.then((r) => (ous = (r.ous ?? []).filter((o) => !o.builtin)))
				.catch(() => {});
		}
	}
	async function createToken(e: SubmitEvent) {
		e.preventDefault();
		tError = '';
		try {
			const r = await api<{ token: DeviceToken; value: string; url: string; ca_sha256?: string; dns?: string; windows?: WindowsInstaller }>('POST', '/devices/tokens', {
				name: tName.trim(),
				expires_in_hours: tHours,
				uses: tUses,
				ou: tOU,
				notify_email: tNotify ? tEmail.trim() : ''
			});
			created = { name: r.token.name, value: r.value, url: r.url || location.origin, ca_sha256: r.ca_sha256, dns: r.dns, windows: r.windows };
			copied = '';
			tOpen = false;
			await load();
		} catch (err) {
			tError = dirErrorText(err);
		}
	}
	async function revoke(t: DeviceToken) {
		if (!window.confirm(`Révoquer le jeton « ${t.name} » ? Les ordinateurs déjà inscrits ne sont pas touchés.`)) return;
		try {
			await api('DELETE', `/devices/tokens/${t.id}`);
			toast(`Jeton « ${t.name} » révoqué`);
			await load();
		} catch (err) {
			error = dirErrorText(err);
		}
	}
	async function copy(what: string, text: string) {
		await navigator.clipboard.writeText(text);
		copied = what;
	}

	const aptCommands = $derived(`sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://libreds.dpnac.fr/key.asc | sudo tee /etc/apt/keyrings/libreds.asc > /dev/null
sudo tee /etc/apt/sources.list.d/libreds.sources > /dev/null <<'EOF'
Types: deb
URIs: https://libreds.dpnac.fr/apt
Suites: trixie
Components: ${channel}
Signed-By: /etc/apt/keyrings/libreds.asc
EOF
sudo apt update && sudo apt install libreds-agent`);
	// With automatic TLS the agent pins the console's internal CA.
	const joinCommand = $derived.by(() => {
		if (!created) return '';
		const pin = created.ca_sha256 && created.url.startsWith('https://') ? ` \\\n  --ca-sha256 ${created.ca_sha256}` : '';
		// A console named in the AD domain is resolved by the controllers only.
		const dns = created.dns ? ` \\\n  --dns ${created.dns}` : '';
		return `sudo libreds-agent join --url ${created.url} \\\n  --token ${created.value}${pin}${dns}`;
	});
	// Windows: PowerShell as administrator. The installer is checked by its
	// SHA-256 (the console's certificate may not be trusted by Windows yet);
	// the token goes through the environment, not the command line.
	const psQuote = (s: string) => `'${s.replaceAll("'", "''")}'`;
	const windowsCommand = $derived.by(() => {
		if (!created?.windows) return '';
		const w = created.windows;
		const pin = created.ca_sha256 && created.url.startsWith('https://') ? ` --ca-sha256 ${created.ca_sha256}` : '';
		// The agent replaces this rule with the domain's once joined.
		const nrpt = created.dns
			? `if (-not (Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'LibreDS' })) {
  Add-DnsClientNrptRule -Namespace ${psQuote(new URL(created.url).hostname)} -NameServers ${psQuote(created.dns)} -Comment 'LibreDS' | Out-Null
  Clear-DnsClientCache
}
`
			: '';
		const dns = created.dns ? ` --dns ${created.dns}` : '';
		// One block: pasted in a console, it stops at the first error.
		// curl.exe (Windows 10 and later) downloads without trusting the
		// console's certificate; Windows PowerShell's script callback fails
		// there ("unexpected error on send"), a certificate policy does not.
		return `& {
$ErrorActionPreference = 'Stop'
${nrpt}$msi = "$env:TEMP\\libreds-agent.msi"
$url = ${psQuote(w.msi_url)}
if (Get-Command curl.exe -ErrorAction SilentlyContinue) {
  curl.exe -k -f -sS -o $msi $url
  if ($LASTEXITCODE -ne 0) { throw "Téléchargement de l'installateur impossible (curl : code $LASTEXITCODE)" }
} elseif ($PSVersionTable.PSVersion.Major -ge 6) {
  Invoke-WebRequest -UseBasicParsing -SkipCertificateCheck -Uri $url -OutFile $msi
} else {
  if (-not ('LibreDSTrustAll' -as [type])) {
    Add-Type 'public class LibreDSTrustAll : System.Net.ICertificatePolicy { public bool CheckValidationResult(System.Net.ServicePoint s, System.Security.Cryptography.X509Certificates.X509Certificate c, System.Net.WebRequest r, int p) { return true; } }'
  }
  $policy = [Net.ServicePointManager]::CertificatePolicy
  [Net.ServicePointManager]::SecurityProtocol = 'Tls12'
  [Net.ServicePointManager]::CertificatePolicy = New-Object LibreDSTrustAll
  try { Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $msi } finally { [Net.ServicePointManager]::CertificatePolicy = $policy }
}
if ((Get-FileHash $msi -Algorithm SHA256).Hash -ne ${psQuote(w.msi_sha256)}) { throw 'Installateur altéré : empreinte SHA-256 différente' }
$p = Start-Process msiexec.exe -ArgumentList '/i', ('"' + $msi + '"'), '/qn' -Wait -PassThru
if ($p.ExitCode -ne 0) { throw "msiexec : code $($p.ExitCode)" }
$env:LIBREDS_AGENT_TOKEN = ${psQuote(created.value)}
$ErrorActionPreference = 'Continue'
& "$env:ProgramFiles\\LibreDS\\libreds-agent.exe" join --url ${psQuote(created.url)}${pin}${dns}
$rc = $LASTEXITCODE
Remove-Item Env:LIBREDS_AGENT_TOKEN
if ($rc -ne 0) { throw "Jonction non terminée (code $rc) : corrigez la cause puis relancez la commande join" }
Restart-Computer -Confirm
}`;
	});
	const isWindows = (d: Device) => d.facts.platform === 'windows';
	const tokenState = (t: DeviceToken) =>
		t.uses_left < 1 ? 'épuisé' : new Date(t.expires_at).getTime() < Date.now() ? 'expiré' : `${t.uses_left} restant${t.uses_left > 1 ? 's' : ''}`;
	const base = $derived(ous[0] ? baseDN(ous[0].dn) : '');
</script>

<svelte:head><title>Ordinateurs — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<div class="muted small">Appareils / Ordinateurs</div>
		<h1>Ordinateurs</h1>
		<p>
			Serveurs Linux et ordinateurs Windows joints au domaine{#if org}{' '}<b>{org.ad_domain}</b>{/if} par l’agent <code>libreds-agent</code> : un
			jeton suffit, aucun mot de passe d’administrateur du domaine n’est saisi sur l’ordinateur. L’agent applique ensuite les
			<a href="/hbac">règles d’accès</a> et les <a href="/sudo">règles sudo</a> (sous Windows : le groupe Administrateurs), et corrige toute
			modification locale.
		</p>
	</div>
	{#if canWrite}<button type="button" class="btnp" onclick={openToken}>+ Ajouter un ordinateur</button>{/if}
</div>

{#if error}<div class="alert error" style="margin-bottom: 12px">{error}</div>{/if}

{#if settings}
	<section class="card pad" style="margin-bottom: 16px">
		<label class="row" style="align-items: flex-start; gap: 10px; flex-wrap: nowrap">
			<input type="checkbox" checked={settings.short_names} disabled={!canPolicies} onchange={(e) => saveShortNames(e.currentTarget.checked)} />
			<span>
				<b>Noms courts sur les serveurs Linux</b><br />
				<span class="muted small">
					Les comptes se connectent avec leur seul identifiant (<span class="mono">ssh p.martin@serveur</span>, dossier
					<span class="mono">/home/p.martin</span>) plutôt qu’avec <span class="mono">p.martin@{org?.ad_domain ?? 'domaine'}</span>. Le changement
					s’applique à tous les serveurs en une minute ; les dossiers personnels déjà créés ne sont pas déplacés.
				</span>
			</span>
		</label>
	</section>
{/if}

{#if devices}
	<section class="card">
		<div class="row" style="justify-content: space-between; padding: 14px 20px">
			<h2>{devices.length} ordinateur{devices.length > 1 ? 's' : ''}</h2>
			{#if agents?.version && agents.updatable}
				{#if outdatedAgents}<span class="chip warn">{outdatedAgents} agent{outdatedAgents > 1 ? 's' : ''} à mettre à jour (version {agents.version})</span>
				{:else if devices.length}<span class="chip ok">Agents à jour ({agents.version})</span>{/if}
			{/if}
		</div>
		<div style="overflow-x: auto">
			<table class="t" style="min-width: 760px">
				<thead>
					<tr>
						<th>Nom</th>
						<th>Système</th>
						<th>Agent</th>
						<th>Adresse</th>
						<th>Dernier contact</th>
						<th>Règles</th>
						{#if canWrite}<th></th>{/if}
					</tr>
				</thead>
				<tbody>
					{#each devices as d (d.id)}
						{@const [label, cls, help] = deviceState(d)}
						{@const [aLabel, aCls, aHelp] = agentState(d)}
						<tr>
							<td><b class="mono nowrap">{d.dns_host_name || d.name}</b><div class="muted small">inscrit le {formatDate(d.enrolled_at)}</div></td>
							<td class="small">
								<span class="chip">{isWindows(d) ? 'Windows' : 'Linux'}</span>
								{d.facts.os || '—'}<div class="muted">{d.facts.kernel}</div>
								{#if d.facts.ssh_password}
									<div class="muted" title="Réglage effectif de sshd (PasswordAuthentication), lu par l’agent">
										Mot de passe SSH : {d.facts.ssh_password === 'allowed' ? 'autorisé' : 'refusé'}
									</div>
								{/if}
							</td>
							<td class="small">
								<span class="mono">{d.facts.agent_version || '—'}</span>
								<div><span class="chip {aCls}" title={aHelp}>{aLabel}</span></div>
								{#if d.update?.version_state === 'outdated' && !d.update.supported}
									<button type="button" class="lnk" onclick={() => (manual = d)}>Mettre à jour…</button>
								{:else if d.update?.version_state === 'outdated' || d.update?.state === 'failed'}
									<a href="/updates">Mises à jour</a>
								{/if}
							</td>
							<td class="mono small">{d.facts.addresses?.length ? d.facts.addresses.join(', ') : d.last_seen_ip || '—'}</td>
							<td class="small">{relative(d.last_seen_at)}</td>
							<td><span class="chip {cls}" title={help}>{label}</span>{#if d.last_error && cls === 'bad'}<div class="small bad-t err">{d.last_error}</div>{/if}</td>
							{#if canWrite}<td style="text-align: right"><button type="button" class="lnk bad-t" onclick={() => remove(d)}>Supprimer</button></td>{/if}
						</tr>
					{:else}
						<tr><td colspan="7" class="muted small">Aucun ordinateur. « Ajouter un ordinateur » crée un jeton et la commande à lancer dessus.</td></tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>
{/if}

{#if tokens.length}
	<section class="card pad" style="margin-top: 16px">
		<h2>Jetons d’enrôlement</h2>
		<div style="overflow-x: auto; margin-top: 10px">
			<table class="t" style="min-width: 620px">
				<thead>
					<tr><th>Nom</th><th>Expire</th><th>Utilisations</th><th>Créé par</th>{#if canWrite}<th></th>{/if}</tr>
				</thead>
				<tbody>
					{#each tokens as t (t.id)}
						<tr>
							<td>
								<b>{t.name}</b>{#if t.ou}<div class="muted small">{ouPath(t.ou, baseDN(t.ou))}</div>{/if}
								{#if t.notify_email}<div class="muted small">Prévient {t.notify_email}</div>{/if}
							</td>
							<td class="small">{formatDate(t.expires_at)}</td>
							<td class="small">{t.used} utilisé{t.used > 1 ? 's' : ''} · {tokenState(t)}</td>
							<td class="small">{t.created_by}</td>
							{#if canWrite}<td style="text-align: right"><button type="button" class="lnk bad-t" onclick={() => revoke(t)}>Révoquer</button></td>{/if}
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	</section>
{/if}

{#if manual}
	{@const m = manual}
	<Modal title={`Mettre à jour l’agent de ${m.name}`} wide onclose={() => ((manual = null), (copied = ''))}>
		<div class="stack">
			<p class="small" style="margin: 0">
				Agent {m.facts.agent_version || '?'} → <b>{agents?.version}</b>. Un agent antérieur à 0.23.0 ne sait pas se mettre à jour : lancez une fois
				cette commande sur l’ordinateur. Ensuite, il se met à jour seul depuis la page
				<a href="/updates">Mises à jour</a> (section « Agents des ordinateurs »). L’inscription et les règles sont conservées.
			</p>
			{#if isWindows(m)}
				{#if windowsUpdate}
					<p class="small" style="margin: 0">Dans PowerShell <b>en administrateur</b> :</p>
					<pre class="snippet secret">{windowsUpdate}</pre>
					<button type="button" class="btn sm" style="align-self: flex-start" onclick={() => copy('update', windowsUpdate)}>{copied === 'update' ? 'Copié' : 'Copier'}</button>
				{:else}
					<div class="alert warn">L’installateur Windows n’est pas disponible sur la console (paquet libreds sans MSI).</div>
				{/if}
			{:else}
				<p class="small" style="margin: 0">Sur le serveur :</p>
				<pre class="snippet">{linuxUpdate}</pre>
				<button type="button" class="btn sm" style="align-self: flex-start" onclick={() => copy('update', linuxUpdate)}>{copied === 'update' ? 'Copié' : 'Copier'}</button>
			{/if}
			<p class="muted small" style="margin: 0">La page se met à jour à la synchronisation suivante de l’agent (une minute au plus).</p>
		</div>
	</Modal>
{/if}

{#if tOpen}
	<Modal title="Ajouter un ordinateur" onclose={() => (tOpen = false)}>
		<form class="stack" onsubmit={createToken}>
			<p class="muted small" style="margin: 0">
				Le jeton permet d’inscrire un ou plusieurs ordinateurs : serveurs Debian ou Ubuntu, Windows 10, 11 ou Server 2016 et plus récents. Leur
				nom devient le nom de l’ordinateur dans l’annuaire (15 caractères au plus).
			</p>
			<label class="field">Nom du jeton<input class="inp" bind:value={tName} maxlength="64" placeholder="Serveurs web, postes de la compta…" autocomplete="off" required /></label>
			<div class="row" style="gap: 12px">
				<label class="field" style="flex: 1">
					Validité
					<select class="inp" bind:value={tHours}>
						<option value={1}>1 heure</option>
						<option value={24}>24 heures</option>
						<option value={168}>7 jours</option>
						<option value={720}>30 jours</option>
					</select>
				</label>
				<label class="field" style="flex: 1">Nombre d’ordinateurs<input class="inp" type="number" min="1" max="1000" bind:value={tUses} /></label>
			</div>
			{#if ous.length}
				<label class="field">
					Unité d’organisation des comptes d’ordinateur
					<select class="inp" bind:value={tOU}>
						<option value="">Computers (par défaut)</option>
						{#each ous as o (o.id)}<option value={o.dn}>{ouPath(o.dn, base)}</option>{/each}
					</select>
				</label>
			{/if}
			<label class="row" style="gap: 8px; align-items: center">
				<input type="checkbox" bind:checked={tNotify} />
				Prévenir par e-mail quand un ordinateur est prêt
			</label>
			{#if tNotify}
				<label class="field">
					Adresse à prévenir
					<input class="inp" type="email" bind:value={tEmail} maxlength="254" placeholder="support@entreprise.fr" autocomplete="email" required />
					<span class="muted small">Un e-mail quand l’ordinateur a rejoint le domaine et appliqué sa politique, et un au premier problème signalé.</span>
				</label>
				{#if smtpReady === false}
					<div class="alert warn">L’envoi d’e-mails n’est pas configuré : réglez-le dans <a href="/smtp">Envoi d’e-mails</a>, sinon aucun message ne partira.</div>
				{/if}
			{/if}
			{#if tError}<div class="alert error">{tError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (tOpen = false)}>Annuler</button>
				<button type="submit" class="btnp" disabled={!tName.trim() || (tNotify && !tEmail.trim())}>Créer le jeton</button>
			</div>
		</form>
	</Modal>
{/if}

{#if created}
	<Modal title="Inscrire un ordinateur — {created.name}" onclose={() => ((created = null), (copied = ''))}>
		<div class="stack">
			<div class="row" role="tablist" style="gap: 6px">
				<button type="button" role="tab" aria-selected={platform === 'linux'} class={platform === 'linux' ? 'btnp sm' : 'btn sm'} onclick={() => (platform = 'linux')}>Linux</button>
				<button type="button" role="tab" aria-selected={platform === 'windows'} class={platform === 'windows' ? 'btnp sm' : 'btn sm'} onclick={() => (platform = 'windows')}>Windows</button>
			</div>
			{#if platform === 'linux'}
				<p style="margin: 0"><b>1.</b> Sur le serveur, installez l’agent depuis le dépôt LibreDS :</p>
				<pre class="snippet">{aptCommands}</pre>
				<div class="row"><button type="button" class="btn sm" onclick={() => copy('apt', aptCommands)}>{copied === 'apt' ? 'Copié' : 'Copier'}</button></div>
				<p style="margin: 0"><b>2.</b> Joignez-le au domaine (le jeton ne sera plus affiché) :</p>
				<pre class="snippet secret">{joinCommand}</pre>
				<div class="row"><button type="button" class="btn" onclick={() => copy('join', joinCommand)}>{copied === 'join' ? 'Copié' : 'Copier la commande'}</button></div>
				<p class="muted small" style="margin: 0">
					L’agent dirige les requêtes DNS du domaine et l’horloge vers les contrôleurs (<span class="mono">--no-dns</span>,
					<span class="mono">--no-ntp</span> pour les laisser), joint le serveur avec un mot de passe à usage unique, configure SSSD, sudo et la
					création des dossiers personnels, puis le serveur apparaît dans cette liste.
				</p>
			{:else if created.windows}
				<p style="margin: 0">
					Dans PowerShell <b>lancé en tant qu’administrateur</b>, collez ce script (le jeton ne sera plus affiché). Il télécharge l’installateur
					depuis cette console, vérifie son empreinte, l’installe, joint l’ordinateur au domaine puis propose de le redémarrer.
				</p>
				<pre class="snippet secret">{windowsCommand}</pre>
				<div class="row"><button type="button" class="btn" onclick={() => copy('win', windowsCommand)}>{copied === 'win' ? 'Copié' : 'Copier le script'}</button></div>
				<p class="muted small" style="margin: 0">
					L’agent confie les noms du domaine à ses contrôleurs (règle NRPT) et règle l’horloge sur eux, joint l’ordinateur avec un mot de passe
					à usage unique, puis, après le redémarrage, applique les règles : groupes des <a href="/sudo">règles sudo</a> dans Administrateurs,
					groupes des <a href="/hbac">règles d’accès</a> autorisés à ouvrir une session (en plus des administrateurs et des comptes locaux) et
					dans Utilisateurs du Bureau à distance. Pour un déploiement par GPO ou Intune, l’installateur seul :
					<a href={created.windows.msi_url}>libreds-agent.msi</a>.
				</p>
			{:else}
				<div class="alert warn small">
					L’installateur Windows n’est pas disponible sur cette console : il est livré dans le paquet <span class="mono">libreds</span> à partir
					de la version 0.3.0, et avec chaque version publiée.
				</div>
			{/if}
		</div>
	</Modal>
{/if}

<style>
	.secret { overflow-wrap: anywhere; word-break: break-all; white-space: pre-wrap; }
	.snippet { margin: 0; padding: 10px 12px; border-radius: 8px; background: var(--bg); font-size: 12px; overflow-x: auto; }
	.err { max-width: 280px; overflow-wrap: anywhere; margin-top: 4px; }
	.bad-t { color: var(--danger); }
	.nowrap { white-space: nowrap; }
</style>
