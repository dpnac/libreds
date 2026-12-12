<script lang="ts">
	import { goto } from '$app/navigation';
	import { api } from '#lib/api.ts';
	import { errorMessage } from '#lib/i18n.ts';
	import { passwordProblems } from '#lib/password.ts';
	import { refresh, requiredPath } from '#lib/session.svelte.ts';
	import Logo from '#lib/components/Logo.svelte';
	import PasswordChecks from '#lib/components/PasswordChecks.svelte';

	let token = $state('');
	let username = $state('admin');
	let displayName = $state('');
	let email = $state('');
	let password = $state('');
	let confirm = $state('');
	let error = $state('');
	let busy = $state(false);

	const valid = $derived(
		token.trim() !== '' && username.trim() !== '' && passwordProblems(password, username).length === 0 && password === confirm
	);

	async function submit(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		busy = true;
		try {
			await api('POST', '/setup', { token: token.trim(), username, display_name: displayName, email, password });
			// Sign in straight away; the next step enrolls the authenticator.
			await api('POST', '/auth/login', { username, password });
			await refresh();
			goto(requiredPath() ?? '/', { replaceState: true });
		} catch (err) {
			error = errorMessage(err);
		} finally {
			busy = false;
		}
	}
</script>

<svelte:head><title>Initialisation — LibreDS</title></svelte:head>

<div class="auth-wrap">
	<form class="card auth-card wide" onsubmit={submit}>
		<Logo />
		<div>
			<h1 style="font-size: 22px">Initialisation de LibreDS</h1>
			<p class="muted" style="margin: 6px 0 0">
				Créez le premier administrateur global. Il configurera ensuite la double authentification.
			</p>
		</div>
		<label class="field"
			>Jeton d’initialisation
			<input class="inp mono" bind:value={token} autocomplete="off" required />
			<span class="muted small" style="font-weight: 400">Sur le serveur : <code>sudo libreds setup-token</code></span>
		</label>
		<label class="field">Identifiant<input class="inp" bind:value={username} autocomplete="username" required /></label>
		<div class="row" style="gap: 12px">
			<label class="field" style="flex: 1 1 200px">Nom affiché<input class="inp" bind:value={displayName} /></label>
			<label class="field" style="flex: 1 1 200px">E-mail<input class="inp" type="email" bind:value={email} /></label>
		</div>
		<label class="field">Mot de passe<input class="inp" type="password" bind:value={password} autocomplete="new-password" required /></label>
		<label class="field">Confirmation<input class="inp" type="password" bind:value={confirm} autocomplete="new-password" required /></label>
		<PasswordChecks {password} {username} />
		{#if confirm && confirm !== password}<div class="alert error">Les mots de passe ne correspondent pas.</div>{/if}
		{#if error}<div class="alert error" role="alert">{error}</div>{/if}
		<button type="submit" class="btnp" disabled={!valid || busy}>Créer l’administrateur</button>
	</form>
</div>
