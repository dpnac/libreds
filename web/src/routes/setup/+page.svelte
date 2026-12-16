<script lang="ts">
	import { goto } from '$app/navigation';
	import { onMount } from 'svelte';
	import { api, ApiError, type Account, type Stage } from '#lib/api.ts';
	import { errorMessage } from '#lib/i18n.ts';
	import { passwordProblems } from '#lib/password.ts';
	import { refresh } from '#lib/session.svelte.ts';
	import {
		domainRe,
		formatLogin,
		hostnameRe,
		loginFormats,
		looksLikeIp,
		netbiosName,
		realm,
		usernameRe
	} from '#lib/org.ts';
	import PasswordChecks from '#lib/components/PasswordChecks.svelte';
	import QrCode from '#lib/components/QrCode.svelte';
	import { fingerprint } from '#lib/format.ts';

	// Setup wizard. Step 1 chooses the role of this server: create the
	// domain (primary controller) or join an existing one (replica). For a
	// primary, steps 2–4 only collect; "Continuer" on step 4 initialises the
	// instance (POST /setup) and signs in, then steps 5–6 enroll TOTP and
	// show the recovery codes. The domain is then created on this machine
	// by itself. The global sign-in state is refreshed only at the end, so
	// the wizard stays on screen until then.
	// For a replica, step 2 shows the certificate of the primary's console
	// for the administrator to confirm, step 3 joins it with an
	// administrator's credentials (POST /setup/replica); this console then
	// relays the API to the primary's.
	const primarySteps = ['Rôle', 'Organisation', 'Contrôleur', 'Administrateur', 'Double authentification', 'Terminé'];
	const replicaSteps = ['Rôle', 'Serveur principal', 'Autorisation', 'Terminé'];
	let step = $state(1);
	let error = $state('');
	let busy = $state(false);

	// This machine, to prefill the controller.
	let host = $state<{ hostname: string; addresses: string[] }>({ hostname: '', addresses: [] });
	// The address this wizard is served from: the console's until public
	// endpoints are declared (Paramètres › Points d'entrée).
	let consoleURL = $state('');
	onMount(async () => {
		consoleURL = location.origin;
		try {
			const r = await api<{ required: boolean; host?: { hostname: string; addresses: string[] } }>('GET', '/setup');
			if (r.host) {
				host = r.host;
				dc1 ||= r.host.hostname;
				ip1 ||= r.host.addresses[0] ?? '';
				myHost ||= r.host.hostname;
				myIp ||= r.host.addresses[0] ?? '';
			}
		} catch {
			// Prefill only.
		}
	});

	// Step 1.
	let token = $state('');
	let role = $state<'primary' | 'replica'>('primary');
	const steps = $derived(role === 'replica' ? replicaSteps : primarySteps);

	// Replica steps.
	let primaryAddr = $state('');
	let probe = $state<{ url: string; ca_sha256: string; subject: string } | null>(null);
	let fpOk = $state(false);
	let joinUser = $state('');
	let joinPass = $state('');
	let joinCode = $state('');
	let myHost = $state('');
	let myIp = $state('');
	let joined = $state<{ primary_url: string; organization: string } | null>(null);

	// Step 2.
	let orgName = $state('');
	let adDomain = $state('');
	let mailDomain = $state('');
	const domain = $derived(adDomain.trim().toLowerCase());
	const mail = $derived(mailDomain.trim().toLowerCase());

	// Step 3.
	let dc1 = $state('');
	let ip1 = $state('');
	const local = $derived(!!host.hostname && dc1.trim().toLowerCase() === host.hostname);

	// Step 4.
	let given = $state('');
	let family = $state('');
	let loginFmt = $state('p.nom');
	let loginTyped = $state('');
	let loginEdited = $state(false);
	let password = $state('');
	let confirm = $state('');
	const username = $derived(loginEdited ? loginTyped : formatLogin(loginFmt, given, family));
	const dupExample = $derived(formatLogin(loginFmt, 'Jean', 'Dupont') + '2');

	// Steps 5 and 6.
	let enrollment = $state<{ secret: string; otpauth_uri: string } | null>(null);
	let code = $state('');
	let verified = $state(false);
	let verifyMsg = $state('');
	let codes = $state<string[]>([]);
	let copied = $state(false);

	const controllers = $derived([{ role: 'primary', hostname: dc1.trim().toLowerCase(), address: ip1.trim() }]);

	const recap = $derived([
		{ k: 'Organisation', v: orgName.trim() },
		{ k: 'Domaine · royaume', v: `${domain} · ${realm(domain)}` },
		{ k: 'Messagerie', v: `prenom.nom@${mail}` },
		{ k: 'Contrôleur principal', v: `${controllers[0].hostname} (${controllers[0].address})${local ? ' · cette machine' : ''}` },
		{ k: 'Format des identifiants', v: loginFmt },
		{ k: 'Administrateur', v: `${username} · Administrateur global` },
		{ k: 'Double authentification', v: 'TOTP activé' }
	]);

	// Server field names mapped to the wizard step and message.
	const fieldInfo: Record<string, [number, string]> = {
		'organization.name': [2, 'Indiquez le nom de l’organisation.'],
		'organization.ad_domain': [2, 'Domaine invalide (ex. entreprise.lan).'],
		'organization.mail_domain': [2, 'Domaine de messagerie invalide (ex. entreprise.fr).'],
		'organization.login_format': [4, 'Format des identifiants inconnu.'],
		controllers: [3, 'Indiquez le contrôleur principal.'],
		username: [4, 'Identifiant invalide (minuscules, chiffres, . _ -).']
	};

	function showApiError(err: unknown) {
		if (err instanceof ApiError && err.code === 'validation_failed') {
			const fields = Object.keys((err.details?.fields as Record<string, string>) ?? {});
			const f = fields[0] ?? '';
			const info = fieldInfo[f] ?? (f.startsWith('controllers') ? [3, 'Nom ou adresse IP du contrôleur invalide.'] : null);
			if (info) {
				step = info[0] as number;
				error = info[1] as string;
				return;
			}
		}
		if (err instanceof ApiError && err.code === 'invalid_setup_token') step = 1;
		error = errorMessage(err);
	}

	async function probePrimary() {
		error = '';
		probe = null;
		fpOk = false;
		if (!primaryAddr.trim()) return (error = 'Indiquez l’adresse du serveur principal.');
		busy = true;
		try {
			probe = await api<{ url: string; ca_sha256: string; subject: string }>('POST', '/setup/replica/probe', {
				token: token.trim(),
				primary: primaryAddr.trim()
			});
		} catch (err) {
			if (err instanceof ApiError && err.code === 'validation_failed') error = 'Adresse invalide (ex. 192.168.1.10 ou dc1.entreprise.lan).';
			else showApiError(err);
		} finally {
			busy = false;
		}
	}

	const joinFields: Record<string, string> = {
		username: 'Indiquez votre identifiant.',
		password: 'Indiquez votre mot de passe.',
		code: 'Indiquez un code de double authentification.',
		hostname: 'Nom d’hôte de cette machine invalide ou déjà utilisé par un autre contrôleur.',
		address: 'Adresse IP de cette machine invalide ou déjà utilisée par un autre contrôleur.'
	};

	async function nextReplica() {
		if (step === 2) {
			if (!probe) return probePrimary();
			if (!fpOk) return (error = 'Confirmez que l’empreinte est identique à celle de la console principale.');
			step = 3;
			return;
		}
		if (step === 3) {
			if (!joinUser.trim() || !joinPass || !joinCode.trim()) return (error = 'Identifiant, mot de passe et code sont obligatoires.');
			if (!hostnameRe.test(myHost.trim().toLowerCase()) || !looksLikeIp(myIp.trim()))
				return (error = 'Nom d’hôte ou adresse IP de cette machine invalide.');
			busy = true;
			try {
				joined = await api<{ primary_url: string; organization: string }>('POST', '/setup/replica', {
					token: token.trim(),
					primary: primaryAddr.trim(),
					ca_sha256: probe?.ca_sha256 ?? '',
					username: joinUser.trim(),
					password: joinPass,
					code: joinCode.replace(/\s/g, ''),
					hostname: myHost.trim().toLowerCase(),
					address: myIp.trim()
				});
				joinPass = joinCode = '';
				step = 4;
			} catch (err) {
				joinCode = '';
				if (err instanceof ApiError && err.code === 'validation_failed') {
					const f = Object.keys((err.details?.fields as Record<string, string>) ?? {})[0] ?? '';
					error = joinFields[f] ?? errorMessage(err);
				} else if (err instanceof ApiError && err.code === 'fingerprint_mismatch') {
					probe = null;
					fpOk = false;
					step = 2;
					error = errorMessage(err);
				} else showApiError(err);
			} finally {
				busy = false;
			}
			return;
		}
		busy = true;
		await refresh();
		goto('/', { replaceState: true });
	}

	async function next() {
		error = '';
		if (role === 'replica' && step > 1) return nextReplica();
		if (step === 1) {
			if (!token.trim()) return (error = 'Saisissez le jeton d’initialisation affiché par « sudo libreds setup-token ».');
			busy = true;
			try {
				await api('POST', '/setup/token', { token: token.trim() });
				step = 2;
			} catch (err) {
				showApiError(err);
			} finally {
				busy = false;
			}
			return;
		}
		if (step === 2) {
			if (!orgName.trim()) return (error = 'Indiquez le nom de l’organisation.');
			if (!domainRe.test(domain)) return (error = 'Domaine invalide (ex. entreprise.lan).');
			if (!domainRe.test(mail)) return (error = 'Domaine de messagerie invalide (ex. entreprise.fr).');
			step = 3;
			return;
		}
		if (step === 3) {
			const [p] = controllers;
			if (!hostnameRe.test(p.hostname) || !looksLikeIp(p.address)) return (error = 'Nom ou adresse IP du contrôleur principal invalide.');
			step = 4;
			return;
		}
		if (step === 4) {
			if (!given.trim() || !family.trim()) return (error = 'Prénom et nom sont obligatoires.');
			if (!usernameRe.test(username)) return (error = 'Identifiant invalide (minuscules, chiffres, . _ -).');
			if (passwordProblems(password, username).length > 0 || password !== confirm)
				return (error = 'Le mot de passe ne respecte pas la politique.');
			busy = true;
			try {
				await api<Account>('POST', '/setup', {
					token: token.trim(),
					organization: { name: orgName.trim(), ad_domain: domain, mail_domain: mail, login_format: loginFmt },
					controllers,
					admin: { given_name: given.trim(), family_name: family.trim(), username, password }
				});
				await api('POST', '/auth/login', { username, password });
				enrollment = await api<{ secret: string; otpauth_uri: string }>('POST', '/me/totp');
				password = confirm = '';
				step = 5;
			} catch (err) {
				showApiError(err);
			} finally {
				busy = false;
			}
			return;
		}
		if (step === 5) {
			if (!verified) return (error = 'Saisissez le code à 6 chiffres de votre application, puis « Vérifier ».');
			step = 6;
			return;
		}
		// Step 6: hand over to the console.
		busy = true;
		await refresh();
		goto('/', { replaceState: true });
	}

	async function verify() {
		error = '';
		verifyMsg = '';
		if (!/^\d{6}$/.test(code)) return (error = 'Saisissez le code à 6 chiffres de votre application.');
		busy = true;
		try {
			const r = await api<{ recovery_codes: string[]; stage: Stage }>('POST', '/me/totp/confirm', { code });
			codes = r.recovery_codes;
			verified = true;
			verifyMsg = 'Code valide : votre application est bien configurée.';
		} catch (err) {
			error = errorMessage(err);
			code = '';
		} finally {
			busy = false;
		}
	}

	function submit(e: SubmitEvent) {
		e.preventDefault();
		if (busy) return;
		if (role === 'primary' && step === 5 && !verified) verify();
		else next();
	}

	function back() {
		error = '';
		step -= 1;
	}

	function codesText(): string {
		return `Codes de secours LibreDS — ${username}\nChaque code ne fonctionne qu'une fois.\n\n${codes.join('\n')}\n`;
	}

	async function copyCodes() {
		await navigator.clipboard.writeText(codesText());
		copied = true;
		setTimeout(() => (copied = false), 2000);
	}

	function downloadCodes() {
		const url = URL.createObjectURL(new Blob([codesText()], { type: 'text/plain' }));
		const a = document.createElement('a');
		a.href = url;
		a.download = `libreds-codes-secours-${username}.txt`;
		a.click();
		URL.revokeObjectURL(url);
	}
</script>

<svelte:head><title>Initialisation — LibreDS</title></svelte:head>

<div class="wiz">
	<div class="brand">
		<div class="mark">
			<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="2" aria-hidden="true"
				><path d="M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z"></path></svg
			>
		</div>
		<div class="brand-txt"><span class="name">LibreDS</span><span class="sub">Initialisation de l'instance</span></div>
	</div>

	<ol class="steps" aria-label="Étapes">
		{#each steps as label, i (label)}
			{@const n = i + 1}
			<li class:active={n === step} class:done={n < step} aria-current={n === step ? 'step' : undefined}>
				<span class="dot">{n < step ? '✓' : n}</span>{label}
			</li>
		{/each}
	</ol>

	<form class="card wcard" onsubmit={submit} novalidate>
		{#if step === 1}
			<div>
				<h1>Rôle de ce serveur</h1>
				<p class="lead">LibreDS s'installe sur chaque contrôleur de domaine. Le premier crée le domaine, les suivants le rejoignent.</p>
			</div>
			<label class="field"
				>Jeton d’initialisation
				<input class="inp mono" bind:value={token} autocomplete="off" spellcheck="false" />
				<span class="hint">Sur le serveur : <code>sudo libreds setup-token</code></span>
			</label>
			<div class="roles" role="radiogroup" aria-label="Rôle">
				<label class="role" class:on={role === 'primary'}>
					<input type="radio" name="role" value="primary" bind:group={role} />
					<span><b>Créer un nouveau domaine</b><span class="hint">Ce serveur devient le contrôleur principal (rôles FSMO).</span></span>
				</label>
				<label class="role" class:on={role === 'replica'}>
					<input type="radio" name="role" value="replica" bind:group={role} />
					<span
						><b>Rejoindre un domaine existant</b><span class="hint"
							>Ce serveur devient un réplica du contrôleur principal ; sa console affiche et modifie les mêmes données.</span
						></span
					>
				</label>
			</div>
		{:else if role === 'replica'}
			{#if step === 2}
				<div>
					<h1>Serveur principal</h1>
					<p class="lead">Adresse de la console LibreDS du contrôleur principal, celui qui a créé le domaine.</p>
				</div>
				<div class="verify">
					<label class="field" style="flex: 1 1 240px"
						>Adresse IP ou nom
						<input
							class="inp"
							bind:value={primaryAddr}
							oninput={() => {
								probe = null;
								fpOk = false;
							}}
							placeholder="192.168.1.10"
							spellcheck="false"
						/>
					</label>
					<button type="button" class="btn" onclick={probePrimary} disabled={busy}>Se connecter</button>
				</div>
				{#if probe}
					<div class="fpbox">
						<div class="k">Empreinte du certificat présenté par {probe.url}</div>
						<div class="secret">{fingerprint(probe.ca_sha256)}</div>
						{#if probe.subject}<div class="hint">Autorité : {probe.subject}</div>{/if}
					</div>
					<label class="check">
						<input type="checkbox" bind:checked={fpOk} />
						<span>
							Elle est identique à celle affichée par la console principale (page Contrôleurs de domaine, « Ajouter un réplica depuis sa propre
							console »).
						</span>
					</label>
					<div class="hint">Si elle diffère, ne continuez pas : un autre serveur pourrait se faire passer pour le principal.</div>
				{/if}
			{:else if step === 3}
				<div>
					<h1>Autorisation</h1>
					<p class="lead">
						Un administrateur du serveur principal autorise ce réplica : son identifiant, son mot de passe et un code de double authentification
						(application TOTP ou code de secours).
					</p>
				</div>
				<div class="g2">
					<label class="field">Identifiant<input class="inp" bind:value={joinUser} autocomplete="username" spellcheck="false" /></label>
					<label class="field">Mot de passe<input class="inp" type="password" bind:value={joinPass} autocomplete="current-password" /></label>
				</div>
				<label class="field"
					>Code de double authentification
					<input class="inp code" bind:value={joinCode} autocomplete="one-time-code" placeholder="123456" spellcheck="false" />
				</label>
				<div class="g2">
					<label class="field">Nom d'hôte de cette machine<input class="inp" bind:value={myHost} placeholder="dc2" spellcheck="false" /></label>
					<label class="field"
						>Adresse IP fixe de cette machine
						<input class="inp" bind:value={myIp} placeholder="192.168.1.11" spellcheck="false" list="host-ips" />
						<datalist id="host-ips">{#each host.addresses as a (a)}<option value={a}></option>{/each}</datalist>
					</label>
				</div>
				<div class="hint">
					Si ce réplica est déjà prévu sur le principal sous ce nom, il est repris ; sinon il y est ajouté. Le domaine n'est servi que sur cette
					adresse : choisissez l'adresse privée (réseau local, VPN), jamais une adresse publique.
				</div>
			{:else}
				<div>
					<h1>Serveur rattaché</h1>
					<p class="lead">Ce serveur a rejoint {joined?.organization || 'le domaine'} ({joined?.primary_url}).</p>
				</div>
				<div class="alert info">
					Le compagnon <code>libreds-dc</code> de cette machine s'enrôle auprès du principal, puis le réplica s'installe automatiquement : jonction
					au domaine, DNS et SYSVOL. Suivez la progression sur la page Contrôleurs de domaine.
				</div>
				<div class="hint">
					Cette console affiche désormais les données du serveur principal : une modification faite ici s'applique au principal. Connectez-vous
					avec votre compte habituel.
				</div>
			{/if}
		{:else if step === 2}
			<div>
				<h1>Votre organisation</h1>
				<p class="lead">Ces informations nomment l'annuaire et le domaine Active Directory.</p>
			</div>
			<label class="field">Nom de l'organisation<input class="inp" bind:value={orgName} autocomplete="organization" /></label>
			<label class="field">Domaine AD<input class="inp" bind:value={adDomain} placeholder="entreprise.lan" spellcheck="false" /></label>
			<label class="field"
				>Domaine de messagerie public (suffixe UPN)<input class="inp" bind:value={mailDomain} placeholder="entreprise.fr" spellcheck="false" /></label
			>
			<div class="hint">
				Chaque utilisateur reçoit automatiquement prenom.nom@{mail || '…'} ; ses UPN valides seront identifiant@{domain || '…'} et identifiant@{mail ||
					'…'}.
			</div>
			<div class="derived">
				<div><div class="k">Royaume Kerberos</div><div class="v">{domain ? realm(domain) : '—'}</div></div>
				<div><div class="k">Nom NetBIOS</div><div class="v">{netbiosName(domain) || '—'}</div></div>
				<div><div class="k">Console (adresse actuelle)</div><div class="v">{consoleURL || '—'}</div></div>
			</div>
		{:else if step === 3}
			<div>
				<h1>Contrôleur principal</h1>
				<p class="lead">Il crée le domaine {domain || '…'} (samba-tool domain provision) et porte les rôles FSMO.</p>
			</div>
			<div class="g2">
				<label class="field">Nom d'hôte<input class="inp" bind:value={dc1} placeholder="dc1" spellcheck="false" /></label>
				<label class="field"
					>Adresse IP fixe
					<input class="inp" bind:value={ip1} placeholder="192.168.1.10" spellcheck="false" list="host-ips" />
					<datalist id="host-ips">{#each host.addresses as a (a)}<option value={a}></option>{/each}</datalist>
				</label>
			</div>
			<div class="hint">
				Le domaine (annuaire, DNS, Kerberos) n'est servi que sur cette adresse : choisissez l'adresse privée (réseau local, VPN) par
				laquelle les postes joignent ce serveur, jamais une adresse publique.
			</div>
			{#if local}
				<div class="alert info">
					C'est cette machine : à la fin de l'assistant, le domaine y est créé automatiquement (compagnon <code>libreds-dc</code>, installé avec
					LibreDS). Suivez la progression sur la page Contrôleurs de domaine.
				</div>
			{:else}
				<div class="alert warn">
					Ce n'est pas cette machine ({host.hostname || 'nom inconnu'}) : installez <code>libreds-dc</code> sur {dc1.trim() || 'le contrôleur'}
					et enrôlez-le depuis la page Contrôleurs ; le domaine sera créé dès son enrôlement.
				</div>
			{/if}
			<div class="hint">
				Réplica : installez LibreDS sur la seconde machine et choisissez « Rejoindre un domaine existant » ; annuaire, DNS et SYSVOL y sont
				répliqués.
			</div>
		{:else if step === 4}
			<div>
				<h1>Premier administrateur</h1>
				<p class="lead">
					Ce compte reçoit le rôle d'administrateur global. Dès que le domaine existe, il y obtient aussi un compte membre de « Domain Admins »,
					avec le même mot de passe.
				</p>
			</div>
			<div class="g2">
				<label class="field">Prénom<input class="inp" bind:value={given} autocomplete="given-name" /></label>
				<label class="field">Nom<input class="inp" bind:value={family} autocomplete="family-name" /></label>
			</div>
			<div class="g2">
				<label class="field"
					>Format des identifiants
					<select class="inp" bind:value={loginFmt}>
						{#each loginFormats as f (f)}<option value={f}>{f}</option>{/each}
					</select>
				</label>
				<label class="field"
					>Identifiant
					<input
						class="inp"
						value={username}
						oninput={(e) => {
							loginTyped = e.currentTarget.value.toLowerCase();
							loginEdited = true;
						}}
						autocomplete="username"
						spellcheck="false"
					/>
				</label>
			</div>
			<div class="hint">Le format s'applique à tous les comptes créés ensuite ; en cas de doublon, un chiffre est ajouté ({dupExample}).</div>
			<div class="g2">
				<label class="field">Mot de passe<input class="inp" type="password" bind:value={password} autocomplete="new-password" /></label>
				<label class="field">Confirmation<input class="inp" type="password" bind:value={confirm} autocomplete="new-password" /></label>
			</div>
			<PasswordChecks {password} {username} {confirm} />
		{:else if step === 5}
			<div>
				<h1>Double authentification</h1>
				<p class="lead">Scannez ce QR code avec une application TOTP (Aegis, FreeOTP, Google Authenticator…), puis saisissez le code affiché.</p>
			</div>
			{#if enrollment}
				<div class="totp">
					<QrCode value={enrollment.otpauth_uri} />
					<div class="totp-info">
						<div class="k">Compte</div>
						<div class="v">{orgName.trim()} : {username}@{domain}</div>
						<div class="k" style="margin-top: 4px">Ou saisissez la clé manuellement</div>
						<div class="secret">{enrollment.secret.match(/.{1,4}/g)?.join(' ')}</div>
					</div>
				</div>
			{/if}
			<div class="verify">
				<label class="field" style="flex: 1 1 180px"
					>Code à 6 chiffres
					<input
						class="inp code"
						value={code}
						oninput={(e) => (code = e.currentTarget.value.replace(/\D/g, '').slice(0, 6))}
						inputmode="numeric"
						autocomplete="one-time-code"
						placeholder="123456"
						disabled={verified}
					/>
				</label>
				<button type="button" class="btn" onclick={verify} disabled={busy || verified}>Vérifier</button>
			</div>
			{#if verifyMsg}<div class="alert ok">{verifyMsg}</div>{/if}
		{:else}
			<div>
				<h1>Tout est prêt</h1>
				<p class="lead">
					L'instance est initialisée. Conservez vos codes de secours en lieu sûr : chacun permet une connexion sans TOTP, une seule fois.
				</p>
			</div>
			{#if local}<div class="alert info">La création du domaine {domain} démarre sur cette machine : suivez-la sur la page Contrôleurs de domaine.</div>{/if}
			<div class="recap">
				{#each recap as r (r.k)}<div class="recap-row"><span class="k">{r.k}</span><span class="v">{r.v}</span></div>{/each}
			</div>
			<div class="codes">
				{#each codes as c (c)}<span>{c}</span>{/each}
			</div>
			<div class="row">
				<button type="button" class="btn sm" onclick={copyCodes}>{copied ? 'Codes copiés' : 'Copier les codes'}</button>
				<button type="button" class="btn sm" onclick={downloadCodes}>Télécharger (.txt)</button>
			</div>
		{/if}

		{#if error}<div class="err" role="alert">{error}</div>{/if}
		<div class="nav">
			{#if step >= 2 && step <= (role === 'replica' ? 3 : 4)}<button type="button" class="btn" onclick={back} disabled={busy}>Retour</button>{/if}
			<span style="flex: 1"></span>
			<button type="submit" class="btnp" disabled={busy || (role === 'primary' && step === 5 && !verified)}
				>{step === steps.length ? 'Ouvrir la console' : role === 'replica' && step === 3 ? 'Rejoindre' : 'Continuer'}</button
			>
		</div>
	</form>
</div>

<style>
	.wiz { min-height: 100vh; display: flex; flex-direction: column; align-items: center; padding: 40px 16px 56px; gap: 24px; }
	.brand { display: flex; align-items: center; gap: 10px; }
	.mark { width: 36px; height: 36px; border-radius: 9px; background: var(--primary); display: flex; align-items: center; justify-content: center; }
	.brand-txt { display: flex; flex-direction: column; }
	.name { font-weight: 700; font-size: 17px; }
	.sub { font-size: 12px; color: var(--muted); }

	.steps { list-style: none; margin: 0; padding: 0; display: flex; flex-wrap: wrap; justify-content: center; gap: 8px 20px; }
	.steps li { display: flex; align-items: center; gap: 8px; font-size: 13px; color: var(--muted); }
	.steps li.active { color: var(--text); font-weight: 600; }
	.steps li.done { color: var(--ok); }
	.dot { width: 24px; height: 24px; border-radius: 50%; display: flex; align-items: center; justify-content: center; font-size: 12px; font-weight: 600; background: #f2f4f7; color: var(--muted); }
	.active .dot { background: var(--primary); color: #fff; }
	.done .dot { background: var(--ok-bg); color: var(--ok); }

	.wcard { width: 100%; max-width: 580px; padding: 28px; display: flex; flex-direction: column; gap: 16px; }
	h1 { font-size: 22px; }
	.lead { margin: 6px 0 0; font-size: 14px; color: var(--muted); }
	.hint { font-size: 12px; color: var(--muted); font-weight: 400; }
	.g2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
	.derived { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; font-size: 13px; background: #f9fafb; border: 1px solid var(--line); border-radius: 8px; padding: 12px; }
	.k { color: var(--muted); }
	.v { font-weight: 600; margin-top: 2px; word-break: break-all; }
	.roles { display: flex; flex-direction: column; gap: 10px; }
	.role { display: flex; gap: 12px; align-items: flex-start; border: 1px solid var(--border); border-radius: 10px; padding: 14px; cursor: pointer; font-size: 14px; }
	.role.on { border-color: var(--primary); background: var(--accent-bg); }
	.role > span { display: flex; flex-direction: column; gap: 2px; }
	.role input { margin-top: 3px; accent-color: var(--primary); }
	.role:has(input:disabled) { cursor: default; opacity: .6; }
	.fpbox { display: flex; flex-direction: column; gap: 6px; font-size: 13px; background: #f9fafb; border: 1px solid var(--line); border-radius: 8px; padding: 12px; }
	.check { display: flex; gap: 10px; align-items: flex-start; font-size: 14px; }
	.check input { margin-top: 3px; accent-color: var(--primary); }

	.totp { display: flex; flex-wrap: wrap; gap: 20px; align-items: center; }
	.totp-info { flex: 1 1 220px; display: flex; flex-direction: column; gap: 8px; font-size: 13px; }
	.secret { font-family: var(--mono); font-weight: 600; font-size: 14px; letter-spacing: .04em; word-break: break-all; }
	.verify { display: flex; gap: 8px; align-items: flex-end; flex-wrap: wrap; }

	.recap { display: flex; flex-direction: column; font-size: 14px; }
	.recap-row { display: flex; justify-content: space-between; gap: 12px; padding: 8px 0; border-bottom: 1px solid var(--line); }
	.recap-row .v { text-align: right; margin: 0; }
	.codes { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }
	.codes span { font-family: var(--mono); font-size: 13px; font-weight: 600; text-align: center; background: #f2f4f7; border-radius: 6px; padding: 8px 4px; }

	.err { font-size: 13px; color: var(--danger); }
	.nav { display: flex; justify-content: space-between; gap: 8px; margin-top: 4px; }

	@media (max-width: 560px) {
		.g2, .derived { grid-template-columns: 1fr; }
	}
</style>
