<script lang="ts">
	// Authenticator app enrollment for a directory user (single sign-on):
	// shows the QR code, then confirms a first code. Replacing an app
	// (replace) first asks for a code of the current one.
	import { api } from '#lib/api.ts';
	import { errorMessage } from '#lib/i18n.ts';
	import CurrentCode from '#lib/components/CurrentCode.svelte';
	import QrCode from '#lib/components/QrCode.svelte';

	let {
		onconfirmed,
		oncancel,
		replace = false
	}: { onconfirmed: (r: { recovery_codes: string[]; stage: string }) => void; oncancel?: () => void; replace?: boolean } = $props();

	let setup = $state<{ secret: string; uri: string } | null>(null);
	let code = $state('');
	let error = $state('');
	let busy = $state(false);

	async function begin(current: string) {
		setup = await api<{ secret: string; uri: string }>('POST', '/sign-in/totp', current ? { current_code: current } : undefined);
	}

	$effect(() => {
		if (!replace) begin('').catch((e) => (error = errorMessage(e)));
	});

	async function confirm(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		busy = true;
		try {
			onconfirmed(await api<{ recovery_codes: string[]; stage: string }>('POST', '/sign-in/totp/confirm', { code }));
		} catch (err) {
			error = errorMessage(err);
			code = '';
		} finally {
			busy = false;
		}
	}
</script>

{#if replace && !setup}
	<p class="muted small" style="margin: 0">L’application actuelle cessera de fonctionner : confirmez d’abord avec l’un de ses codes.</p>
	<CurrentCode action="Continuer" onsubmit={begin} oncancel={() => oncancel?.()} />
{:else}
<form class="stack" onsubmit={confirm}>
	<p class="muted" style="margin: 0">
		Scannez ce QR code avec une application d’authentification (Aegis, FreeOTP, Google Authenticator…), puis saisissez le code
		affiché.
	</p>
	{#if setup}
		<div class="row" style="gap: 20px; align-items: flex-start">
			<QrCode value={setup.uri} />
			<div class="stack" style="flex: 1 1 200px">
				<div class="small muted">Clé manuelle :</div>
				<code class="secret">{setup.secret.match(/.{1,4}/g)?.join(' ')}</code>
				<label class="field"
					>Code à 6 chiffres<input class="inp code" bind:value={code} inputmode="numeric" autocomplete="one-time-code" required /></label
				>
			</div>
		</div>
	{/if}
	{#if error}<div class="alert error" role="alert">{error}</div>{/if}
	<div class="row">
		<button type="submit" class="btnp" disabled={!setup || busy}>Activer</button>
		{#if oncancel}<button type="button" class="btn" onclick={oncancel}>Annuler</button>{/if}
	</div>
</form>
{/if}

<style>
	.secret { font-size: 14px; background: #f9fafb; border: 1px solid var(--line); border-radius: 8px; padding: 8px 10px; word-break: break-all; }
</style>
