<script lang="ts">
	import { goto } from '$app/navigation';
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

	// Setup wizard, as in the reference mock-up. Steps 1–3 only collect;
	// "Continuer" on step 3 initialises the instance (POST /setup) and signs
	// in. Steps 4–5 then enroll TOTP and show the recovery codes. The global
	// sign-in state is refreshed only at the end, so the wizard stays on
	// screen until then.
	const steps = ['Organisation', 'Contrôleurs', 'Administrateur', 'Double authentification', 'Terminé'];
	let step = $state(1);
	let error = $state('');
	let busy = $state(false);

	// Step 1.
	let token = $state('');
	let orgName = $state('');
	let adDomain = $state('');
	let mailDomain = $state('');
	const domain = $derived(adDomain.trim().toLowerCase());
	const mail = $derived(mailDomain.trim().toLowerCase());

	// Step 2.
	let dc1 = $state('');
	let ip1 = $state('');
	let replica = $state(true);
	let dc2 = $state('');
	let ip2 = $state('');

	// Step 3.
	let given = $state('');
	let family = $state('');
	let loginFmt = $state('p.nom');
	let loginTyped = $state('');
	let loginEdited = $state(false);
	let password = $state('');
	let confirm = $state('');
	const username = $derived(loginEdited ? loginTyped : formatLogin(loginFmt, given, family));
	const dupExample = $derived(formatLogin(loginFmt, 'Jean', 'Dupont') + '2');

	// Steps 4 and 5.
	let enrollment = $state<{ secret: string; otpauth_uri: string } | null>(null);
	let code = $state('');
	let verified = $state(false);
	let verifyMsg = $state('');
	let codes = $state<string[]>([]);
	let copied = $state(false);

	const controllers = $derived([
		{ role: 'primary', hostname: dc1.trim().toLowerCase(), address: ip1.trim() },
		...(replica ? [{ role: 'replica', hostname: dc2.trim().toLowerCase(), address: ip2.trim() }] : [])
	]);

	const recap = $derived([
		{ k: 'Organisation', v: orgName.trim() },
		{ k: 'Domaine · royaume', v: `${domain} · ${realm(domain)}` },
		{ k: 'Messagerie', v: `prenom.nom@${mail}` },
		{ k: 'Contrôleurs', v: controllers.map((d) => `${d.hostname} (${d.address})`).join(' + ') },
		{ k: 'Format des identifiants', v: loginFmt },
		{ k: 'Administrateur', v: `${username} · Administrateur global` },
		{ k: 'Double authentification', v: 'TOTP activé' }
	]);

	// Server field names mapped to the wizard step and message.
	const fieldInfo: Record<string, [number, string]> = {
		'organization.name': [1, 'Indiquez le nom de l’organisation.'],
		'organization.ad_domain': [1, 'Domaine invalide (ex. entreprise.lan).'],
		'organization.mail_domain': [1, 'Domaine de messagerie invalide (ex. entreprise.fr).'],
		'organization.login_format': [3, 'Format des identifiants inconnu.'],
		controllers: [2, 'Indiquez un contrôleur principal et au plus un réplica.'],
		username: [3, 'Identifiant invalide (minuscules, chiffres, . _ -).']
	};

	function showApiError(err: unknown) {
		if (err instanceof ApiError && err.code === 'validation_failed') {
			const fields = Object.keys((err.details?.fields as Record<string, string>) ?? {});
			const f = fields[0] ?? '';
			const info = fieldInfo[f] ?? (f.startsWith('controllers') ? [2, 'Nom ou adresse IP de contrôleur invalide, ou en double.'] : null);
			if (info) {
				step = info[0] as number;
				error = info[1] as string;
				return;
			}
		}
		if (err instanceof ApiError && err.code === 'invalid_setup_token') step = 1;
		error = errorMessage(err);
	}

	async function next() {
		error = '';
		if (step === 1) {
			if (!token.trim()) return (error = 'Saisissez le jeton d’initialisation affiché par « sudo libreds setup-token ».');
			if (!orgName.trim()) return (error = 'Indiquez le nom de l’organisation.');
			if (!domainRe.test(domain)) return (error = 'Domaine invalide (ex. entreprise.lan).');
			if (!domainRe.test(mail)) return (error = 'Domaine de messagerie invalide (ex. entreprise.fr).');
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
			const [p, r] = controllers;
			if (!hostnameRe.test(p.hostname) || !looksLikeIp(p.address)) return (error = 'Nom ou adresse IP du contrôleur principal invalide.');
			if (r && (!hostnameRe.test(r.hostname) || !looksLikeIp(r.address))) return (error = 'Nom ou adresse IP du réplica invalide.');
			if (r && (r.hostname === p.hostname || r.address === p.address)) return (error = 'Le réplica doit avoir un nom et une IP différents.');
			step = 3;
			return;
		}
		if (step === 3) {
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
				step = 4;
			} catch (err) {
				showApiError(err);
			} finally {
				busy = false;
			}
			return;
		}
		if (step === 4) {
			if (!verified) return (error = 'Saisissez le code à 6 chiffres de votre application, puis « Vérifier ».');
			step = 5;
			return;
		}
		// Step 5: hand over to the console.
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
		if (step === 4 && !verified) verify();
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
				<h1>Votre organisation</h1>
				<p class="lead">Ces informations nomment l'annuaire et le domaine Active Directory.</p>
			</div>
			<label class="field"
				>Jeton d’initialisation
				<input class="inp mono" bind:value={token} autocomplete="off" spellcheck="false" />
				<span class="hint">Sur le serveur : <code>sudo libreds setup-token</code></span>
			</label>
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
				<div><div class="k">URL de la console</div><div class="v">https://libreds.{domain || '…'}</div></div>
			</div>
		{:else if step === 2}
			<div>
				<h1>Contrôleurs de domaine</h1>
				<p class="lead">
					Le contrôleur principal crée le domaine (samba-tool domain provision). Un réplica le rejoint et réplique annuaire, DNS et SYSVOL.
				</p>
			</div>
			<div class="box">
				<div class="box-title">Contrôleur principal · rôles FSMO</div>
				<div class="g2">
					<label class="field">Nom d'hôte<input class="inp" bind:value={dc1} placeholder="dc1" spellcheck="false" /></label>
					<label class="field">Adresse IP<input class="inp" bind:value={ip1} placeholder="192.168.1.10" spellcheck="false" /></label>
				</div>
			</div>
			<label class="check"><input type="checkbox" bind:checked={replica} /> Ajouter un contrôleur réplica (recommandé)</label>
			{#if replica}
				<div class="box">
					<div class="box-title">Réplica · samba-tool domain join {domain || '…'} DC</div>
					<div class="g2">
						<label class="field">Nom d'hôte<input class="inp" bind:value={dc2} placeholder="dc2" spellcheck="false" /></label>
						<label class="field">Adresse IP<input class="inp" bind:value={ip2} placeholder="192.168.1.11" spellcheck="false" /></label>
					</div>
					<div class="hint">
						Le SYSVOL n'étant pas répliqué par Samba, LibreDS configure une synchronisation (rsync) du principal vers le réplica.
					</div>
				</div>
			{/if}
			<div class="alert info">
				Les contrôleurs sont enregistrés à l'initialisation. Leur installation (provision du domaine, jonction du réplica) sera lancée depuis la
				console avec le connecteur annuaire, dans une prochaine version.
			</div>
		{:else if step === 3}
			<div>
				<h1>Premier administrateur</h1>
				<p class="lead">Ce compte reçoit le rôle d'administrateur global et administre toute l'instance.</p>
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
		{:else if step === 4}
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
			{#if step === 2 || step === 3}<button type="button" class="btn" onclick={back} disabled={busy}>Retour</button>{/if}
			<span style="flex: 1"></span>
			<button type="submit" class="btnp" disabled={busy || (step === 4 && !verified)}>{step === 5 ? 'Ouvrir la console' : 'Continuer'}</button>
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
	.box { border: 1px solid var(--border); border-radius: 10px; padding: 14px; display: flex; flex-direction: column; gap: 10px; }
	.box-title { font-size: 13px; font-weight: 600; }
	.check { display: flex; gap: 10px; align-items: center; font-size: 14px; font-weight: 500; }
	.check input { width: 18px; height: 18px; accent-color: var(--primary); }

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
