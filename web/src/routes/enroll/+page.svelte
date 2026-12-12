<script lang="ts">
	import { goto } from '$app/navigation';
	import { api, type Stage } from '#lib/api.ts';
	import { errorMessage } from '#lib/i18n.ts';
	import { auth, refresh, requiredPath } from '#lib/session.svelte.ts';
	import Logo from '#lib/components/Logo.svelte';
	import QrCode from '#lib/components/QrCode.svelte';
	import RecoveryCodes from '#lib/components/RecoveryCodes.svelte';

	let enrollment = $state<{ secret: string; otpauth_uri: string } | null>(null);
	let code = $state('');
	let codes = $state<string[]>([]);
	let kept = $state(false);
	let error = $state('');
	let busy = $state(false);
	const username = auth.session?.account.username ?? '';

	$effect(() => {
		api<{ secret: string; otpauth_uri: string }>('POST', '/me/totp')
			.then((r) => (enrollment = r))
			.catch((e) => (error = errorMessage(e)));
	});

	async function confirm(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		busy = true;
		try {
			const r = await api<{ recovery_codes: string[]; stage: Stage }>('POST', '/me/totp/confirm', { code });
			codes = r.recovery_codes;
		} catch (err) {
			error = errorMessage(err);
			code = '';
		} finally {
			busy = false;
		}
	}

	async function done() {
		await refresh();
		goto(requiredPath() ?? '/', { replaceState: true });
	}

	async function logout() {
		await api('POST', '/auth/logout').catch(() => {});
		await refresh();
	}
</script>

<svelte:head><title>Double authentification — LibreDS</title></svelte:head>

<div class="auth-wrap">
	<div class="card auth-card wide">
		<Logo />
		{#if codes.length === 0}
			<form class="stack" onsubmit={confirm}>
				<div>
					<h1 style="font-size: 22px">Double authentification</h1>
					<p class="muted" style="margin: 6px 0 0">
						La double authentification est obligatoire pour les administrateurs. Scannez ce QR code avec une application TOTP
						(Aegis, FreeOTP, Google Authenticator…), puis saisissez le code affiché.
					</p>
				</div>
				{#if enrollment}
					<div class="row" style="gap: 20px; align-items: flex-start">
						<QrCode value={enrollment.otpauth_uri} />
						<div class="stack" style="flex: 1 1 200px">
							<div class="small muted">Saisie manuelle de la clé :</div>
							<code class="secret">{enrollment.secret.match(/.{1,4}/g)?.join(' ')}</code>
							<label class="field"
								>Code à 6 chiffres<input class="inp code" bind:value={code} inputmode="numeric" autocomplete="one-time-code" required /></label
							>
						</div>
					</div>
				{/if}
				{#if error}<div class="alert error" role="alert">{error}</div>{/if}
				<button type="submit" class="btnp" disabled={!enrollment || busy}>Activer</button>
				{#if auth.session?.stage === 'enroll'}<button type="button" class="btn" onclick={logout}>Se déconnecter</button>{/if}
			</form>
		{:else}
			<h1 style="font-size: 22px">Codes de secours</h1>
			<RecoveryCodes {codes} {username} />
			<label class="row small"><input type="checkbox" bind:checked={kept} /> J’ai conservé mes codes de secours</label>
			<button type="button" class="btnp" disabled={!kept} onclick={done}>Continuer</button>
		{/if}
	</div>
</div>

<style>
	.secret { font-size: 14px; background: #f9fafb; border: 1px solid var(--line); border-radius: 8px; padding: 8px 10px; word-break: break-all; }
</style>
