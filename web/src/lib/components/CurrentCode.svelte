<script lang="ts">
	// Asks for a code of the current second factor (authenticator app or
	// recovery code) before it is changed: an open session is not enough.
	import { errorMessage } from '#lib/i18n.ts';

	let {
		action,
		onsubmit,
		oncancel
	}: { action: string; onsubmit: (code: string) => Promise<void>; oncancel: () => void } = $props();

	let code = $state('');
	let error = $state('');
	let busy = $state(false);

	async function submit(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		busy = true;
		try {
			await onsubmit(code.trim());
		} catch (err) {
			error = errorMessage(err);
			code = '';
		} finally {
			busy = false;
		}
	}
</script>

<form class="stack" onsubmit={submit}>
	<label class="field"
		>Code actuel : application d’authentification ou code de secours
		<!-- svelte-ignore a11y_autofocus -->
		<input class="inp code" bind:value={code} autocomplete="one-time-code" required autofocus />
	</label>
	{#if error}<div class="alert error" role="alert">{error}</div>{/if}
	<div class="row">
		<button type="submit" class="btnp" disabled={busy || code.trim() === ''}>{action}</button>
		<button type="button" class="btn" onclick={oncancel}>Annuler</button>
	</div>
</form>
