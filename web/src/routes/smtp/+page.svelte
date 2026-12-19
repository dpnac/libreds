<script lang="ts">
	// Outgoing e-mail: the SMTP server LibreDS sends through, and a test
	// message to check it.
	import { onMount } from 'svelte';
	import { ApiError, api, type SMTPSettings } from '#lib/api.ts';
	import { errorMessage, formatDate } from '#lib/i18n.ts';
	import { auth, can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';

	type Security = SMTPSettings['security'];
	const defaultPorts: Record<Security, number> = { starttls: 587, tls: 465, none: 25 };

	let settings = $state<SMTPSettings | null>(null);
	let error = $state('');
	let fieldErr = $state<Record<string, string>>({});
	let busy = $state(false);
	const canWrite = $derived(can('settings.write'));

	// Form.
	let host = $state('');
	let port = $state(587);
	let security = $state<Security>('starttls');
	let username = $state('');
	let password = $state('');
	let clearPassword = $state(false);
	let from = $state('');
	let fromName = $state('');
	let to = $state('');
	let testResult = $state<{ ok: boolean; text: string } | null>(null);

	function fill(s: SMTPSettings) {
		settings = s;
		host = s.host;
		port = s.port;
		security = s.security;
		username = s.username;
		password = '';
		clearPassword = false;
		from = s.from;
		fromName = s.from_name;
	}

	async function load() {
		try {
			fill(await api<SMTPSettings>('GET', '/smtp'));
			error = '';
		} catch (err) {
			error = errorMessage(err);
		}
	}
	onMount(() => {
		to = auth.session?.account.email ?? '';
		load();
	});

	const dirty = $derived(
		!!settings &&
			(host !== settings.host ||
				port !== settings.port ||
				security !== settings.security ||
				username !== settings.username ||
				password !== '' ||
				clearPassword ||
				from !== settings.from ||
				fromName !== settings.from_name)
	);

	function setSecurity(next: Security) {
		if (port === defaultPorts[security]) port = defaultPorts[next];
		security = next;
	}

	const fieldLabels: Record<string, string> = {
		host: 'Serveur',
		port: 'Port',
		security: 'Sécurité',
		username: 'Utilisateur',
		password: 'Mot de passe',
		from: 'Expéditeur',
		from_name: 'Nom de l’expéditeur',
		to: 'Destinataire du test'
	};
	const fieldCodes: Record<string, string> = {
		invalid: 'valeur invalide',
		required: 'obligatoire',
		too_long: 'trop long',
		auth_requires_tls:
			'un compte ne peut être envoyé sans chiffrement qu’à un relais sur cette machine : choisissez STARTTLS ou TLS implicite'
	};
	function fieldText(f: string, code: string) {
		if (f === 'from' && code === 'invalid') return 'adresse e-mail seule attendue (le nom va dans « Nom de l’expéditeur »)';
		if (f === 'host' && code === 'invalid') return 'nom de serveur ou adresse IP attendu';
		return fieldCodes[code] ?? code;
	}
	function showError(err: unknown) {
		fieldErr = {};
		if (err instanceof ApiError && err.code === 'validation_failed') {
			fieldErr = (err.details?.fields ?? {}) as Record<string, string>;
			error = '';
			return;
		}
		error = errorMessage(err);
	}

	async function save(): Promise<boolean> {
		busy = true;
		try {
			const body: Record<string, unknown> = { host, port: Number(port), security, username, from, from_name: fromName };
			if (password !== '') body.password = password;
			else if (clearPassword) body.password = '';
			fill(await api<SMTPSettings>('PUT', '/smtp', body));
			fieldErr = {};
			error = '';
			toast('Serveur d’envoi enregistré');
			return true;
		} catch (err) {
			showError(err);
			return false;
		} finally {
			busy = false;
		}
	}

	async function sendTest() {
		testResult = null;
		if (dirty && !(await save())) return;
		busy = true;
		try {
			fill(await api<SMTPSettings>('POST', '/smtp/test', { to: to.trim() }));
			fieldErr = {};
			error = '';
			testResult = { ok: true, text: `E-mail de test accepté par le serveur pour ${to.trim()}. Vérifiez sa réception (et le dossier des indésirables).` };
		} catch (err) {
			if (err instanceof ApiError && err.code === 'validation_failed') {
				showError(err);
			} else {
				const detail = err instanceof ApiError ? (err.details?.message as string | undefined) : undefined;
				testResult = { ok: false, text: errorMessage(err) + (detail ? ` Réponse : ${detail}` : '') };
			}
			await load();
		} finally {
			busy = false;
		}
	}

	const chip = $derived.by(() => {
		if (!settings?.configured) return { cls: '', text: 'Non configuré' };
		if (settings.status === 'ok') return { cls: 'ok', text: 'Opérationnel' };
		if (settings.status === 'failed') return { cls: 'bad', text: 'En échec' };
		return { cls: 'warn', text: 'Non vérifié' };
	});

	// What LibreDS will send through this server.
	const mails = [
		['E-mail de test', 'Depuis cette page, pour vérifier le serveur', 'Disponible'],
		['Réinitialisation de mot de passe', 'Lien envoyé à l’utilisateur (mot de passe oublié)', 'Prochainement'],
		['Mot de passe temporaire', 'À la création d’un compte', 'Prochainement'],
		['Certificat proche de l’échéance', 'Aux administrateurs', 'Prochainement'],
		['Alerte de sécurité', 'Connexion inhabituelle, MFA réinitialisée', 'Prochainement']
	];
</script>

<svelte:head><title>Envoi d’e-mails — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<div class="muted small">Infrastructure / Envoi d’e-mails</div>
		<div class="title-row">
			<h1>Envoi d’e-mails</h1>
			{#if settings}<span class="chip {chip.cls}">{chip.text}</span>{/if}
		</div>
		<p>Serveur SMTP utilisé pour les réinitialisations, mots de passe temporaires et alertes.</p>
	</div>
</div>

{#if error}<div class="alert error" style="margin-bottom: 12px">{error}</div>{/if}

{#if settings}
	<div class="cols">
		<section class="card pad stack main">
			<h2>Serveur SMTP</h2>
			<form class="stack" novalidate onsubmit={(e) => { e.preventDefault(); save(); }}>
				<div class="g2">
					<label class="field">
						Serveur
						<input class="inp" bind:value={host} placeholder="smtp.example.test" autocomplete="off" spellcheck="false" disabled={!canWrite} />
						{#if fieldErr.host}<span class="ferr">{fieldText('host', fieldErr.host)}</span>{/if}
					</label>
					<label class="field">
						Port
						<input class="inp" type="number" min="1" max="65535" inputmode="numeric" bind:value={port} disabled={!canWrite} />
						{#if fieldErr.port}<span class="ferr">{fieldText('port', fieldErr.port)}</span>{/if}
					</label>
					<label class="field">
						Sécurité
						<select class="inp" value={security} onchange={(e) => setSecurity(e.currentTarget.value as Security)} disabled={!canWrite}>
							<option value="starttls">STARTTLS (587)</option>
							<option value="tls">TLS implicite (465)</option>
							<option value="none">Aucune (25, déconseillé)</option>
						</select>
						{#if fieldErr.security}<span class="ferr">{fieldText('security', fieldErr.security)}</span>{/if}
					</label>
					<label class="field">
						Utilisateur
						<input class="inp" bind:value={username} autocomplete="off" spellcheck="false" placeholder="vide : relais sans authentification" disabled={!canWrite} />
						{#if fieldErr.username}<span class="ferr">{fieldText('username', fieldErr.username)}</span>{/if}
					</label>
					<label class="field">
						Mot de passe
						<input class="inp" type="password" bind:value={password} autocomplete="new-password" disabled={!canWrite || clearPassword}
							placeholder={settings.password_set && !clearPassword ? 'inchangé (jamais affiché)' : 'mot de passe d’application'} />
						{#if settings.password_set && canWrite}
							<span class="row check small">
								<input id="smtp-clear" type="checkbox" bind:checked={clearPassword} onchange={() => (password = '')} />
								<label for="smtp-clear">Retirer le mot de passe enregistré</label>
							</span>
						{/if}
						{#if fieldErr.password}<span class="ferr">{fieldText('password', fieldErr.password)}</span>{/if}
					</label>
					<label class="field">
						Expéditeur
						<input class="inp" type="email" bind:value={from} placeholder="no-reply@example.test" autocomplete="off" spellcheck="false" disabled={!canWrite} />
						{#if fieldErr.from}<span class="ferr">{fieldText('from', fieldErr.from)}</span>{/if}
					</label>
					<label class="field span2">
						<span>Nom de l’expéditeur <span class="muted small">(facultatif)</span></span>
						<input class="inp" bind:value={fromName} placeholder="Annuaire de l’entreprise" disabled={!canWrite} />
						{#if fieldErr.from_name}<span class="ferr">{fieldText('from_name', fieldErr.from_name)}</span>{/if}
					</label>
				</div>
				{#if security === 'none'}
					<div class="alert warn small">
						Sans chiffrement, les messages circulent en clair. À réserver à un relais local ou de confiance ; aucun mot de passe ne lui est envoyé
						s’il n’est pas sur cette machine.
					</div>
				{/if}
				{#if canWrite}
					<div class="actions">
						<label class="field grow">
							Envoyer un test à
							<input class="inp" type="email" bind:value={to} placeholder="adresse@example.test" autocomplete="off" />
							{#if fieldErr.to}<span class="ferr">{fieldText('to', fieldErr.to)}</span>{/if}
						</label>
						<button type="button" class="btn" disabled={busy || !to.trim() || (!settings.configured && !(host && from))} onclick={sendTest}>
							Envoyer le test
						</button>
						<button type="submit" class="btnp" disabled={busy || !dirty}>Enregistrer</button>
					</div>
				{/if}
			</form>
			{#if testResult}
				<div class="alert {testResult.ok ? 'ok' : 'error'} small">{testResult.text}</div>
			{/if}
			<p class="muted small" style="margin: 0">
				{#if settings.checked_at}
					Dernier envoi le {formatDate(settings.checked_at)} :
					{settings.status === 'ok' ? 'accepté par le serveur.' : settings.status === 'failed' ? 'refusé.' : 'réglages modifiés depuis.'}
				{:else}
					Aucun envoi pour l’instant : envoyez un test pour vérifier les réglages.
				{/if}
				{#if settings.status === 'failed' && settings.last_error}<br /><span class="mono err-text">{settings.last_error}</span>{/if}
			</p>
			<p class="muted small" style="margin: 0">
				Le mot de passe est conservé chiffré et n’est jamais affiché ni écrit dans le journal d’audit. Avec STARTTLS ou TLS implicite, le
				certificat du serveur est vérifié (autorités reconnues par le système). Changer le serveur, le compte ou l’expéditeur repasse l’état à
				« Non vérifié ». Modifié le {formatDate(settings.updated_at)}{settings.updated_by ? ` par ${settings.updated_by}` : ''}.
			</p>
		</section>

		<section class="card pad stack side">
			<h2>E-mails envoyés par LibreDS</h2>
			<ul class="mails">
				{#each mails as [name, desc, when] (name)}
					<li>
						<div><b>{name}</b><br /><span class="muted small">{desc}</span></div>
						<span class="chip {when === 'Disponible' ? 'ok' : ''}">{when}</span>
					</li>
				{/each}
			</ul>
		</section>
	</div>
{/if}

<style>
	.title-row { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
	.title-row h1 { margin: 0; }
	.cols { display: flex; flex-wrap: wrap; gap: 20px; align-items: flex-start; }
	.main { flex: 3 1 480px; min-width: 0; }
	.side { flex: 2 1 300px; min-width: 0; }
	.g2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
	.span2 { grid-column: 1 / -1; }
	.ferr { color: var(--danger); font-size: 12px; font-weight: 400; }
	.check { align-items: center; gap: 6px; font-weight: 400; }
	.check label { font-weight: 400; }
	.actions { display: flex; gap: 8px; flex-wrap: wrap; align-items: flex-end; border-top: 1px solid var(--line); padding-top: 12px; }
	.grow { flex: 1 1 220px; }
	.mails { list-style: none; margin: 0; padding: 0; }
	.mails li { display: flex; justify-content: space-between; gap: 10px; align-items: flex-start; padding: 8px 0; border-bottom: 1px solid var(--line); font-size: 14px; }
	.mails li:last-child { border-bottom: 0; }
	.err-text { overflow-wrap: anywhere; }
	@media (max-width: 760px) {
		.g2 { grid-template-columns: minmax(0, 1fr); }
		.actions button { flex: 1 1 auto; }
	}
</style>
