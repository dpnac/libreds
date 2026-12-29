<script lang="ts">
	// Mon espace: self-service of a directory user signed in through the
	// single sign-on (profile, applications, password, second factor,
	// application passwords, SSH access, sessions).
	import { tick } from 'svelte';
	import { goto } from '$app/navigation';
	import { api, ApiError, type AccountSSH, type AppPassword, type MyAccount, type MyApp, type SSHUserCert, type SSOStatus, type UserSession } from '#lib/api.ts';
	import { appExpiries, appUsageLabel, appUsages, errorMessage, formatDate, relative } from '#lib/i18n.ts';
	import BrandFooter from '#lib/components/BrandFooter.svelte';
	import Logo from '#lib/components/Logo.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import PasswordChecks from '#lib/components/PasswordChecks.svelte';
	import RecoveryCodes from '#lib/components/RecoveryCodes.svelte';
	import CurrentCode from '#lib/components/CurrentCode.svelte';
	import TotpSetup from '#lib/components/TotpSetup.svelte';
	import SmartCards from './SmartCards.svelte';
	import Passkeys from './Passkeys.svelte';
	import Elevation from './Elevation.svelte';
	import SSHKeys from '#lib/components/SSHKeys.svelte';

	let status = $state<SSOStatus>({ enabled: false });
	let account = $state<MyAccount | null>(null);
	let apps = $state<MyApp[]>([]);
	let sessions = $state<UserSession[]>([]);
	let appPasswords = $state<AppPassword[]>([]);
	let ssh = $state<AccountSSH>({ enabled: false });
	let loadError = $state('');

	$effect(() => {
		load();
	});

	async function load() {
		try {
			status = await api<SSOStatus>('GET', '/sign-in').catch(() => ({ enabled: false }));
			account = await api<MyAccount>('GET', '/account');
			await Promise.all([loadApps(), loadSessions(), loadAppPasswords(), loadSSH()]);
			// Reached by /compte#app-passwords: the section appears after the data.
			if (location.hash === '#app-passwords') {
				await tick();
				document.getElementById('app-passwords')?.scrollIntoView({ block: 'start' });
			}
		} catch (e) {
			if (e instanceof ApiError && (e.status === 401 || e.code === 'stage_required')) {
				goto('/connexion', { replaceState: true });
				return;
			}
			loadError = errorMessage(e);
		}
	}
	async function loadAccount() {
		account = await api<MyAccount>('GET', '/account');
	}
	async function loadApps() {
		apps = (await api<{ apps: MyApp[] | null }>('GET', '/account/apps')).apps ?? [];
	}
	async function loadSessions() {
		sessions = (await api<{ sessions: UserSession[] | null }>('GET', '/account/sessions')).sessions ?? [];
	}
	async function loadAppPasswords() {
		appPasswords = (await api<{ app_passwords: AppPassword[] | null }>('GET', '/account/app-passwords')).app_passwords ?? [];
	}

	async function loadSSH() {
		ssh = await api<AccountSSH>('GET', '/account/ssh').catch(() => ({ enabled: false }));
	}

	async function signOut() {
		// The SAML applications of the session are logged out on the way
		// (redirect_to), then the browser comes back to the sign-in page.
		const r = await api<{ redirect_to?: string } | undefined>('POST', '/sign-in/sign-out').catch(() => undefined);
		if (r?.redirect_to) {
			window.location.assign(r.redirect_to);
			return;
		}
		goto('/connexion', { replaceState: true });
	}

	const user = $derived(account?.user);
	const initials = $derived(
		user ? ((user.given_name?.[0] ?? '') + (user.family_name?.[0] ?? '') || user.login.slice(0, 2)).toUpperCase() : ''
	);

	// ------------------------------------------------------------ password
	let current = $state('');
	let next = $state('');
	let confirmPwd = $state('');
	let pwdMsg = $state<{ ok: boolean; text: string } | null>(null);
	let pwdBusy = $state(false);
	const pwdValid = $derived(current !== '' && next !== '' && next === confirmPwd);
	async function changePassword(e: SubmitEvent) {
		e.preventDefault();
		pwdMsg = null;
		pwdBusy = true;
		try {
			await api('POST', '/sign-in/password', { current_password: current, new_password: next });
			current = next = confirmPwd = '';
			pwdMsg = { ok: true, text: 'Mot de passe modifié. Vos autres sessions ont été fermées.' };
			await Promise.all([loadAccount(), loadSessions()]);
		} catch (err) {
			pwdMsg = { ok: false, text: errorMessage(err) };
		} finally {
			pwdBusy = false;
		}
	}

	// ------------------------------------------------------------ second factor
	let configuring = $state(false);
	let codes = $state<string[]>([]);
	async function totpDone(r: { recovery_codes: string[] }) {
		configuring = false;
		codes = r.recovery_codes;
		await loadAccount();
	}
	// Asking for new recovery codes: a code of the current factor first.
	let regenerating = $state(false);
	async function regenerate(current: string) {
		codes = (await api<{ recovery_codes: string[] }>('POST', '/account/recovery-codes', { current_code: current })).recovery_codes;
		regenerating = false;
		await loadAccount();
	}

	// ------------------------------------------------------------ application passwords
	let apOpen = $state(false);
	let apName = $state('');
	let apUsages = $state<string[]>(['imap', 'smtp']);
	let apNets = $state('');
	let apExpiry = $state(0);
	let apError = $state('');
	let apListError = $state('');
	let apSecret = $state<{ name: string; password: string } | null>(null);
	let copied = $state(false);
	function openAppPassword() {
		apName = '';
		apUsages = ['imap', 'smtp'];
		apNets = '';
		apExpiry = 0;
		apError = '';
		apOpen = true;
	}
	async function createAppPassword(e: SubmitEvent) {
		e.preventDefault();
		apError = '';
		try {
			const r = await api<{ app_password: AppPassword; password: string }>('POST', '/account/app-passwords', {
				name: apName.trim(),
				usages: apUsages,
				allowed_networks: apNets.split(/[\s,;]+/).filter(Boolean),
				expires_in_days: apExpiry
			});
			apOpen = false;
			copied = false;
			apSecret = { name: r.app_password.name, password: r.password };
			await Promise.all([loadAppPasswords(), loadAccount()]);
		} catch (err) {
			apError = errorMessage(err);
		}
	}
	async function revokeAppPassword(p: AppPassword) {
		if (!window.confirm(`Révoquer « ${p.name} » ? Les appareils qui l’utilisent ne pourront plus se connecter.`)) return;
		apListError = '';
		try {
			await api('DELETE', `/account/app-passwords/${p.id}`);
			await Promise.all([loadAppPasswords(), loadAccount()]);
		} catch (err) {
			apListError = errorMessage(err);
		}
	}
	async function copy(text: string) {
		await navigator.clipboard.writeText(text);
		copied = true;
	}

	// ------------------------------------------------------------ SSH
	const origin = typeof window === 'undefined' ? '' : window.location.origin;
	let sshKey = $state('');
	let sshCert = $state<SSHUserCert | null>(null);
	let sshError = $state('');
	let sshCopied = $state('');
	// PowerShell: install libreds-cli for the user, sign in, then at each session.
	const winCommands = [
		'$d = "$env:LOCALAPPDATA\\Programs\\libreds"',
		'New-Item -ItemType Directory -Force $d | Out-Null',
		'Move-Item -Force "$env:USERPROFILE\\Downloads\\libreds-cli.exe" $d',
		'Unblock-File "$d\\libreds-cli.exe"',
		`& "$d\\libreds-cli.exe" ssh login --url ${origin}`,
		'& "$d\\libreds-cli.exe" ssh autostart'
	].join('\n');
	async function signKey(e: SubmitEvent) {
		e.preventDefault();
		sshError = '';
		try {
			sshCert = await api<SSHUserCert>('POST', '/account/ssh/certificate', { public_key: sshKey.trim() });
			sshCopied = '';
		} catch (err) {
			const field = err instanceof ApiError ? (err.details?.fields as Record<string, string> | undefined)?.public_key : undefined;
			sshError =
				field === 'post_quantum'
					? 'Clé post-quantique (ssh-mldsa…) pas encore acceptée : créez une clé avec ssh-keygen -t ed25519.'
					: err instanceof ApiError && err.code === 'validation_failed'
						? 'Clé publique illisible ou non acceptée (ed25519, ECDSA ou RSA 2048 bits et plus).'
						: errorMessage(err);
		}
	}
	function downloadCert(c: SSHUserCert) {
		const url = URL.createObjectURL(new Blob([c.certificate + '\n'], { type: 'text/plain' }));
		const a = document.createElement('a');
		a.href = url;
		a.download = (sshKey.trim().startsWith('ssh-rsa') ? 'id_rsa' : sshKey.trim().startsWith('ecdsa') ? 'id_ecdsa' : 'id_ed25519') + '-cert.pub';
		a.click();
		URL.revokeObjectURL(url);
	}
	async function sshCopy(what: string, text: string) {
		await navigator.clipboard.writeText(text);
		sshCopied = what;
	}

	// ------------------------------------------------------------ sessions
	let sessError = $state('');
	let sessInfo = $state('');
	async function revoke(s: UserSession) {
		if (s.current && !window.confirm('Fermer cette session vous déconnecte. Continuer ?')) return;
		sessError = sessInfo = '';
		try {
			await api('DELETE', `/account/sessions/${s.id}`);
			if (s.current) {
				goto('/connexion', { replaceState: true });
				return;
			}
			await loadSessions();
		} catch (err) {
			sessError = errorMessage(err);
		}
	}
	async function revokeOthers() {
		sessError = sessInfo = '';
		try {
			const r = await api<{ revoked: number }>('POST', '/account/sessions/revoke-others');
			sessInfo = r.revoked ? `${r.revoked} session${r.revoked > 1 ? 's' : ''} fermée${r.revoked > 1 ? 's' : ''}.` : 'Aucune autre session.';
			await loadSessions();
		} catch (err) {
			sessError = errorMessage(err);
		}
	}

	// A short description of a browser from its user agent.
	function client(ua: string): string {
		const browser = /Edg\//.test(ua)
			? 'Edge'
			: /Firefox\//.test(ua)
				? 'Firefox'
				: /Chrome\//.test(ua)
					? 'Chrome'
					: /Safari\//.test(ua)
						? 'Safari'
						: '';
		const os = /Windows/.test(ua)
			? 'Windows'
			: /Android/.test(ua)
				? 'Android'
				: /iPhone|iPad/.test(ua)
					? 'iOS'
					: /Mac OS X/.test(ua)
						? 'macOS'
						: /Linux/.test(ua)
							? 'Linux'
							: '';
		return [browser, os].filter(Boolean).join(' · ') || 'Navigateur';
	}
	const day = (iso: string) => new Date(iso).toLocaleDateString('fr-FR');
</script>

<svelte:head><title>Mon espace — {status.organization || 'LibreDS'}</title></svelte:head>

<div class="self">
	<header class="top">
		<div class="row" style="gap: 10px; flex-wrap: nowrap">
			<Logo />
			<span class="muted">Mon espace{status.organization ? ` ${status.organization}` : ''}</span>
		</div>
		{#if user}
			<div class="row" style="gap: 10px; flex-wrap: nowrap">
				<span class="avatar">{initials}</span>
				<button type="button" class="btn sm" onclick={signOut}>Se déconnecter</button>
			</div>
		{/if}
	</header>

	<main class="body">
		{#if loadError}
			<div class="alert error">{loadError}</div>
		{:else if !account || !user}
			<p class="muted" aria-busy="true">Chargement…</p>
		{:else}
			<h1>Bonjour {user.given_name || user.display_name || user.login}</h1>

			<div class="grid">
				<section class="card pad stack" aria-label="Profil">
					<div class="row" style="gap: 12px; flex-wrap: nowrap">
						<span class="avatar lg">{initials}</span>
						<div style="min-width: 0">
							<b>{user.display_name || user.login}</b>
							<div class="muted small mono">{user.upn || user.login}</div>
						</div>
					</div>
					<dl class="kv small">
						<dt>Identifiant</dt><dd class="mono">{user.login}</dd>
						<dt>E-mail</dt><dd>{user.mail || '—'}</dd>
						{#if user.title || user.department}<dt>Fonction</dt><dd>{[user.title, user.department].filter(Boolean).join(' · ')}</dd>{/if}
						<dt>Double authentification</dt><dd
							>{[account.mfa.totp ? 'application' : '', account.mfa.passkeys ? `${account.mfa.passkeys} passkey${account.mfa.passkeys > 1 ? 's' : ''}` : '']
								.filter(Boolean)
								.join(' · ') || 'non configurée'}</dd
						>
						<dt>Mots de passe d’application</dt><dd>{account.app_passwords}</dd>
					</dl>
					{#if account.groups.length}
						<div class="row" style="gap: 6px">{#each account.groups as g (g)}<span class="chip">{g}</span>{/each}</div>
					{/if}
					<p class="muted small" style="margin: 0">Nom, unité et groupes sont gérés par votre administrateur.</p>
				</section>

				<section class="card pad stack" aria-label="Mes applications">
					<h2>Mes applications</h2>
					{#each apps as a (a.id)}
						<div class="item">
							<span class="letter">{a.name.slice(0, 1).toUpperCase()}</span>
							<div style="flex: 1; min-width: 0"><b>{a.name}</b><div class="muted small">Connexion unique</div></div>
							{#if a.url}<a class="btn sm" href={a.url} target="_blank" rel="noopener noreferrer">Ouvrir</a>{/if}
						</div>
					{:else}
						<p class="muted" style="margin: 0">Aucune application ne vous est attribuée.</p>
					{/each}
				</section>

				<form class="card pad stack" onsubmit={changePassword} aria-label="Mot de passe">
					<h2>Mot de passe</h2>
					{#if user.must_change_password}
						<div class="alert warn">Votre mot de passe a expiré ou est temporaire : choisissez-en un nouveau.</div>
					{:else if user.password_last_set}
						<p class="muted small" style="margin: 0">Changé {relative(user.password_last_set)}.</p>
					{/if}
					<label class="field">Mot de passe actuel<input class="inp" type="password" bind:value={current} autocomplete="current-password" /></label>
					<label class="field">Nouveau mot de passe<input class="inp" type="password" bind:value={next} autocomplete="new-password" /></label>
					<label class="field">Confirmation<input class="inp" type="password" bind:value={confirmPwd} autocomplete="new-password" /></label>
					<PasswordChecks password={next} username={user.login} confirm={confirmPwd} />
					{#if pwdMsg}<div class="alert {pwdMsg.ok ? 'ok' : 'error'}">{pwdMsg.text}</div>{/if}
					<div><button type="submit" class="btnp" disabled={!pwdValid || pwdBusy}>Changer le mot de passe</button></div>
					<p class="muted small" style="margin: 0">Le changement est appliqué dans l’annuaire (sessions Windows et Linux) et dans le SSO.</p>
				</form>

				<section class="card pad stack" aria-label="Double authentification">
					<h2>Double authentification</h2>
					{#if account.mfa.console}
						<div class="item">
							<div style="flex: 1">
								<b>Application d’authentification de la console</b>
								<div class="muted small">
									Vous êtes administrateur : la connexion demande le code de l’application configurée pour la console, ou l’un
									de ses codes de secours (restants : <b>{account.mfa.recovery_codes}</b>). Gérez-les depuis la console
									d’administration.
								</div>
							</div>
							<span class="chip ok">Active</span>
						</div>
					{:else if configuring}
						<TotpSetup onconfirmed={totpDone} oncancel={() => (configuring = false)} replace={account.mfa.totp} />
					{:else if regenerating}
						<p class="muted small" style="margin: 0">Les codes de secours actuels ne fonctionneront plus.</p>
						<CurrentCode action="Générer de nouveaux codes" onsubmit={regenerate} oncancel={() => (regenerating = false)} />
					{:else}
						<div class="item">
							<div style="flex: 1">
								<b>Application d’authentification (TOTP)</b>
								<div class="muted small">
									{account.mfa.totp ? `Activée${account.mfa.enabled_at ? ' le ' + day(account.mfa.enabled_at) : ''}` : 'Non configurée'}
								</div>
							</div>
							<span class="chip {account.mfa.totp ? 'ok' : 'warn'}">{account.mfa.totp ? 'Active' : 'Inactive'}</span>
							<button type="button" class="btn sm" onclick={() => ((configuring = true), (codes = []))}>{account.mfa.totp ? 'Reconfigurer' : 'Configurer'}</button>
						</div>
						{#if account.mfa.totp}
							<div class="item">
								<div style="flex: 1">
									<b>Codes de secours</b>
									<div class="muted small">
										À utiliser si vous perdez votre téléphone. Chaque code ne sert qu’une fois. Restants : <b>{account.mfa.recovery_codes}</b>
									</div>
								</div>
								{#if account.mfa.recovery_codes <= 3}<span class="chip warn">à renouveler</span>{/if}
								<button type="button" class="btn sm" onclick={() => ((regenerating = true), (codes = []))}>Générer de nouveaux codes</button>
							</div>
						{/if}
						{#if codes.length}<RecoveryCodes {codes} username={user.login} />{/if}
					{/if}
				</section>

				<Passkeys onchange={loadAccount} />

				<section class="card pad stack wide" aria-label="Mots de passe d’application" id="app-passwords">
					<div class="row" style="justify-content: space-between">
						<div>
							<h2>Mots de passe d’application</h2>
							<p class="muted small" style="margin: 2px 0 0">
								Pour les logiciels qui ne gèrent pas la double authentification (messagerie IMAP/SMTP, CalDAV…).
							</p>
						</div>
						<button type="button" class="btn sm" onclick={openAppPassword}>+ Nouveau</button>
					</div>
					<div style="overflow-x: auto">
						<table class="t">
							<thead><tr><th>Nom</th><th>Usages</th><th class="hide-m">Créé le</th><th>Dernière utilisation</th><th></th></tr></thead>
							<tbody>
								{#each appPasswords as p (p.id)}
									<tr>
										<td><b>{p.name}</b>{#if p.expires_at}<div class="muted small">expire le {day(p.expires_at)}</div>{/if}</td>
										<td class="small">{p.usages.map(appUsageLabel).join(' · ')}</td>
										<td class="hide-m muted">{day(p.created_at)}</td>
										<td class="muted">{relative(p.last_used_at)}</td>
										<td style="text-align: right"><button type="button" class="lnk danger-t" onclick={() => revokeAppPassword(p)}>Révoquer</button></td>
									</tr>
								{:else}
									<tr><td colspan="5" class="muted">Aucun mot de passe d’application.</td></tr>
								{/each}
							</tbody>
						</table>
					</div>
					{#if apListError}<div class="alert error">{apListError}</div>{/if}
				</section>

				<section class="card pad stack wide" aria-label="Clés SSH">
					<SSHKeys base="/account/ssh-keys" canWrite
						intro="Vos clés publiques sont installées sur les serveurs Linux du domaine (sous une minute) : vous vous y connectez avec la clé privée correspondante, là où les règles d’accès vous l’autorisent."
						empty="Aucune clé enregistrée." />
				</section>

				{#if ssh.enabled && ssh.ca}
					{@const sc = ssh.ca}
					<section class="card pad stack wide" aria-label="Accès SSH">
						<div>
							<h2>Accès SSH</h2>
							<p class="muted small" style="margin: 2px 0 0">
								Un certificat SSH valable {sc.user_validity_hours} heure{sc.user_validity_hours > 1 ? 's' : ''} ouvre vos sessions sur les serveurs
								Linux du domaine, sans clé à faire installer. Comptes : {#each sc.principals ?? [] as p, i (p)}{i ? ', ' : ''}<code>{p}</code>{/each}.
							</p>
						</div>
						<div class="item">
							<div>
								<b>Avec libreds-cli (recommandé)</b>
								<div class="muted small">Une nouvelle clé, validée ici par un code, ajoutée à ssh-agent jusqu’à l’expiration du certificat.
									Ensuite, <code>libreds-cli ssh autostart</code> la redemande à chaque ouverture de session : il suffit de cliquer « Autoriser ».</div>
								<div class="code-row"><code class="mono">libreds-cli ssh login --url {origin}</code>
									<button type="button" class="btn sm" onclick={() => sshCopy('cmd', `libreds-cli ssh login --url ${origin}`)}>{sshCopied === 'cmd' ? 'Copié' : 'Copier'}</button></div>
								<div class="muted small" style="margin-top: 6px">Linux : <code>sudo apt install libreds-cli</code> (dépôt LibreDS), sans <code>sudo</code> ensuite.</div>
							</div>
						</div>
						{#if ssh.cli_windows}
							{@const cw = ssh.cli_windows}
							<div class="item">
								<div class="stack" style="gap: 6px">
									<b>Sur Windows</b>
									<div class="muted small">Téléchargez libreds-cli (version {cw.version}, {Math.round(cw.size / 1048576)} Mo), puis lancez ces commandes dans PowerShell (sans l’exécuter en administrateur).</div>
									<div><a class="btn" href="/api/v1/account/ssh/cli/windows" download="libreds-cli.exe">Télécharger libreds-cli.exe</a></div>
									<div class="code-row"><code class="mono multi">{winCommands}</code>
										<button type="button" class="btn sm" onclick={() => sshCopy('win', winCommands)}>{sshCopied === 'win' ? 'Copié' : 'Copier'}</button></div>
									<div class="muted small">SHA-256 : <span class="mono key">{cw.sha256}</span></div>
								</div>
							</div>
						{/if}
						<form class="item" onsubmit={signKey}>
							<div class="stack" style="gap: 8px">
								<b>Avec votre clé</b>
								<span class="muted small">Collez votre clé publique (contenu de <code>~/.ssh/id_ed25519.pub</code>, créée par <code>ssh-keygen -t ed25519</code>) : enregistrez le certificat à côté, sous le nom proposé.</span>
								<textarea class="inp mono" rows="2" bind:value={sshKey} placeholder="ssh-ed25519 AAAA… vous@poste" aria-label="Clé publique"></textarea>
								<div><button type="submit" class="btnp" disabled={!sshKey.trim()}>Obtenir un certificat</button></div>
								{#if sshError}<div class="alert error">{sshError}</div>{/if}
								{#if sshCert}
									<div class="alert ok">Certificat valable jusqu’au {formatDate(sshCert.valid_before)} pour la clé <span class="mono">{sshCert.fingerprint}</span>.</div>
									<div class="row">
										<button type="button" class="btn" onclick={() => downloadCert(sshCert!)}>Télécharger</button>
										<button type="button" class="btn" onclick={() => sshCopy('cert', sshCert!.certificate)}>{sshCopied === 'cert' ? 'Copié' : 'Copier'}</button>
									</div>
								{/if}
							</div>
						</form>
						<div class="item">
							<div>
								<b>Reconnaître les serveurs</b>
								<div class="muted small">Ajoutez cette ligne à <code>~/.ssh/known_hosts</code> (ou lancez <code>libreds-cli ssh known-hosts</code>) : les serveurs du domaine sont reconnus par leur certificat.</div>
								<div class="code-row"><code class="mono key">{sc.known_hosts}</code>
									<button type="button" class="btn sm" onclick={() => sshCopy('kh', sc.known_hosts)}>{sshCopied === 'kh' ? 'Copié' : 'Copier'}</button></div>
							</div>
						</div>
					</section>
				{/if}

				<Elevation />

				<SmartCards />

				<section class="card pad stack wide" aria-label="Sessions actives">
					<div class="row" style="justify-content: space-between">
						<h2>Sessions actives</h2>
						{#if sessions.length > 1}<button type="button" class="btn sm" onclick={revokeOthers}>Déconnecter les autres sessions</button>{/if}
					</div>
					{#each sessions as s (s.id)}
						<div class="item">
							<div style="flex: 1; min-width: 0">
								<b>{s.app_names?.length ? s.app_names.join(', ') : 'Mon espace'}</b>
								{#if s.current}<span class="chip accent" style="margin-left: 6px">Cette session</span>{/if}
								<div class="muted small">{client(s.user_agent)} · {s.ip || '—'} · depuis le {formatDate(s.created_at)} · actif {relative(s.last_seen_at)}</div>
							</div>
							<button type="button" class="lnk danger-t" onclick={() => revoke(s)}>Révoquer</button>
						</div>
					{/each}
					{#if sessInfo}<div class="alert ok">{sessInfo}</div>{/if}
					{#if sessError}<div class="alert error">{sessError}</div>{/if}
				</section>
			</div>
		{/if}
	</main>
	<div class="foot"><BrandFooter /></div>
</div>

{#if apOpen}
	<Modal title="Nouveau mot de passe d’application" onclose={() => (apOpen = false)}>
		<form class="stack" onsubmit={createAppPassword}>
			<p class="small" style="margin: 0">
				Un mot de passe par appareil ou logiciel, à utiliser à la place de votre mot de passe. Il ne permet ni d’ouvrir une session Windows
				ou Linux, ni de vous connecter à Mon espace.
			</p>
			<label class="field">Nom<input class="inp" bind:value={apName} maxlength="64" placeholder="Téléphone, messagerie du portable…" autocomplete="off" required /></label>
			<fieldset class="field usages">
				<legend>Usages</legend>
				{#each appUsages as x (x.key)}
					<label class="row"><input type="checkbox" value={x.key} bind:group={apUsages} /> {x.label} <span class="muted small">{x.help}</span></label>
				{/each}
			</fieldset>
			<label class="field">Réseaux autorisés
				<textarea class="inp mono" rows="2" bind:value={apNets} placeholder="vide : depuis n’importe où · 192.0.2.10 · 198.51.100.0/24"></textarea>
			</label>
			<label class="field">Expiration
				<select class="inp" bind:value={apExpiry}>
					{#each appExpiries as [d, label] (d)}<option value={d}>{label}</option>{/each}
				</select>
			</label>
			{#if apError}<div class="alert error">{apError}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (apOpen = false)}>Annuler</button>
				<button type="submit" class="btnp" disabled={!apName.trim() || apUsages.length === 0}>Créer</button>
			</div>
		</form>
	</Modal>
{/if}

{#if apSecret}
	<Modal title="Mot de passe d’application" onclose={() => (apSecret = null)}>
		<div class="stack">
			<p style="margin: 0"><b>{apSecret.name}</b> : copiez ce mot de passe maintenant, il ne sera plus affiché.</p>
			<code class="otp">{apSecret.password}</code>
			<div class="row">
				<button type="button" class="btn" onclick={() => copy(apSecret!.password)}>{copied ? 'Copié' : 'Copier'}</button>
				<button type="button" class="btnp" onclick={() => (apSecret = null)}>J’ai noté</button>
			</div>
		</div>
	</Modal>
{/if}

<style>
	.self { min-height: 100vh; background: var(--bg); }
	.top { display: flex; justify-content: space-between; align-items: center; gap: 12px; padding: 12px 24px; background: var(--surface); border-bottom: 1px solid var(--border); }
	.foot { display: flex; justify-content: center; padding: 0 24px 24px; }
	.body { max-width: 1100px; margin: 0 auto; padding: 24px; }
	.body h1 { margin: 0 0 18px; font-size: 24px; }
	.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(340px, 100%), 1fr)); gap: 20px; align-items: start; }
	.grid > * { min-width: 0; }
	.wide { grid-column: 1 / -1; }
	.item { display: flex; align-items: center; gap: 12px; padding: 10px 0; border-top: 1px solid var(--line); flex-wrap: wrap; }
	.item:first-of-type { border-top: 0; }
	.item > div { flex: 1 1 200px; }
	.letter { width: 34px; height: 34px; border-radius: 8px; background: var(--accent-bg); color: var(--link); font-weight: 700; display: inline-flex; align-items: center; justify-content: center; }
	.avatar.lg { width: 44px; height: 44px; font-size: 15px; }
	.kv { display: grid; grid-template-columns: max-content 1fr; gap: 8px 20px; margin: 0; }
	.kv dt { color: var(--muted); }
	.kv dd { margin: 0; overflow-wrap: anywhere; }
	.otp { font-size: 18px; background: #f9fafb; border: 1px solid var(--line); border-radius: 8px; padding: 12px; text-align: center; letter-spacing: .04em; overflow-wrap: anywhere; word-break: break-all; }
	.usages { border: 0; padding: 0; margin: 0; }
	.danger-t { color: var(--danger); }
	.code-row { display: flex; gap: 8px; align-items: flex-start; margin-top: 6px; }
	.code-row code { flex: 1; min-width: 0; background: #f9fafb; border: 1px solid var(--line); border-radius: 6px; padding: 8px 10px; font-size: 13px; overflow-wrap: anywhere; }
	.key { word-break: break-all; }
	.multi { white-space: pre-wrap; }
	@media (max-width: 640px) { .top, .body { padding: 12px; } .top .muted { display: none; } .kv { grid-template-columns: 1fr; gap: 2px; } .kv dd { margin-bottom: 6px; } }
</style>
