<script lang="ts">
	import { goto } from '$app/navigation';
	import { api } from '#lib/api.ts';
	import { errorMessage } from '#lib/i18n.ts';
	import { passwordProblems } from '#lib/password.ts';
	import { auth, refresh, requiredPath } from '#lib/session.svelte.ts';
	import Logo from '#lib/components/Logo.svelte';
	import PasswordChecks from '#lib/components/PasswordChecks.svelte';

	let current = $state('');
	let password = $state('');
	let confirm = $state('');
	let error = $state('');
	let busy = $state(false);
	const username = auth.session?.account.username ?? '';
	const valid = $derived(current !== '' && passwordProblems(password, username).length === 0 && password === confirm);

	async function submit(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		busy = true;
		try {
			await api('POST', '/me/password', { current_password: current, new_password: password });
			await refresh();
			goto(requiredPath() ?? '/', { replaceState: true });
		} catch (err) {
			error = errorMessage(err);
		} finally {
			busy = false;
		}
	}
</script>

<svelte:head><title>Nouveau mot de passe — LibreDS</title></svelte:head>

<div class="auth-wrap">
	<form class="card auth-card" onsubmit={submit}>
		<Logo />
		<div>
			<h1 style="font-size: 22px">Choisissez votre mot de passe</h1>
			<p class="muted" style="margin: 6px 0 0">Le mot de passe provisoire de <b>{username}</b> doit être remplacé.</p>
		</div>
		<label class="field">Mot de passe provisoire<input class="inp" type="password" bind:value={current} autocomplete="current-password" required /></label>
		<label class="field">Nouveau mot de passe<input class="inp" type="password" bind:value={password} autocomplete="new-password" required /></label>
		<label class="field">Confirmation<input class="inp" type="password" bind:value={confirm} autocomplete="new-password" required /></label>
		<PasswordChecks {password} {username} {confirm} />
		{#if error}<div class="alert error" role="alert">{error}</div>{/if}
		<button type="submit" class="btnp" disabled={!valid || busy}>Enregistrer</button>
	</form>
</div>
