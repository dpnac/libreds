<script lang="ts">
	import { api } from '#lib/api.ts';
	import { errorMessage, formatDate } from '#lib/i18n.ts';
	import { passwordProblems } from '#lib/password.ts';
	import { auth, refresh } from '#lib/session.svelte.ts';
	import CurrentCode from '#lib/components/CurrentCode.svelte';
	import PasswordChecks from '#lib/components/PasswordChecks.svelte';
	import RecoveryCodes from '#lib/components/RecoveryCodes.svelte';

	const session = $derived(auth.session!);
	const account = $derived(session.account);

	let current = $state('');
	let password = $state('');
	let confirm = $state('');
	let pwdMsg = $state<{ ok: boolean; text: string } | null>(null);
	let codes = $state<string[]>([]);

	const valid = $derived(current !== '' && passwordProblems(password, account.username).length === 0 && password === confirm);

	async function changePassword(e: SubmitEvent) {
		e.preventDefault();
		pwdMsg = null;
		try {
			await api('POST', '/me/password', { current_password: current, new_password: password });
			current = password = confirm = '';
			pwdMsg = { ok: true, text: 'Mot de passe modifié. Vos autres sessions ont été fermées.' };
		} catch (err) {
			pwdMsg = { ok: false, text: errorMessage(err) };
		}
	}

	// New recovery codes: a code of the current factor first.
	let regenerating = $state(false);
	async function regenerate(current: string) {
		codes = (await api<{ recovery_codes: string[] }>('POST', '/me/recovery-codes', { current_code: current })).recovery_codes;
		regenerating = false;
		await refresh();
	}
</script>

<svelte:head><title>Mon espace — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<h1>Mon espace</h1>
		<p>Votre compte administrateur, votre mot de passe et votre double authentification.</p>
	</div>
</div>

<section class="card pad">
	<dl class="kv">
		<dt>Identifiant</dt><dd class="mono">{account.username}</dd>
		<dt>Nom affiché</dt><dd>{account.display_name || '—'}</dd>
		<dt>E-mail</dt><dd>{account.email || '—'}</dd>
		<dt>Rôles</dt><dd class="row">{#each account.roles as r (r)}<span class="chip accent">{r}</span>{/each}</dd>
		<dt>Dernière connexion</dt><dd>{formatDate(account.last_login_at)}</dd>
	</dl>
</section>

<div class="row" style="gap: 24px; align-items: flex-start">
	<form class="card pad stack" style="flex: 1 1 340px" onsubmit={changePassword}>
		<h2>Mot de passe</h2>
		<label class="field">Mot de passe actuel<input class="inp" type="password" bind:value={current} autocomplete="current-password" /></label>
		<label class="field">Nouveau mot de passe<input class="inp" type="password" bind:value={password} autocomplete="new-password" /></label>
		<label class="field">Confirmation<input class="inp" type="password" bind:value={confirm} autocomplete="new-password" /></label>
		<PasswordChecks {password} username={account.username} {confirm} />
		{#if pwdMsg}<div class="alert {pwdMsg.ok ? 'ok' : 'error'}">{pwdMsg.text}</div>{/if}
		<div><button type="submit" class="btnp" disabled={!valid}>Modifier le mot de passe</button></div>
	</form>

	<section class="card pad stack" style="flex: 1 1 340px">
		<h2>Double authentification</h2>
		{#if account.totp_enabled}
			<div class="row"><span class="chip ok">Application TOTP active</span></div>
			<p class="muted" style="margin: 0">
				Codes de secours restants : <b>{session.recovery_codes_remaining ?? 0}</b>
				{#if (session.recovery_codes_remaining ?? 0) <= 3}<span class="chip warn">à renouveler</span>{/if}
			</p>
			{#if codes.length}
				<RecoveryCodes {codes} username={account.username} />
			{:else if regenerating}
				<p class="muted small" style="margin: 0">Les codes de secours actuels ne fonctionneront plus.</p>
				<CurrentCode action="Générer de nouveaux codes" onsubmit={regenerate} oncancel={() => (regenerating = false)} />
			{:else}
				<div><button type="button" class="btn" onclick={() => (regenerating = true)}>Générer de nouveaux codes de secours</button></div>
			{/if}
			<p class="muted small" style="margin: 0">Pour changer d’application, demandez à un autre administrateur de réinitialiser votre double authentification.</p>
		{:else}
			<p class="muted" style="margin: 0">Aucune application d’authentification n’est configurée.</p>
			<div><a class="btnp" href="/enroll" style="text-decoration: none">Configurer</a></div>
		{/if}
	</section>
</div>

<style>
	.kv { display: grid; grid-template-columns: max-content 1fr; gap: 10px 24px; margin: 0; }
	.kv dt { color: var(--muted); }
	.kv dd { margin: 0; }
</style>
