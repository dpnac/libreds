<script lang="ts">
	// Asks for a code of the current second factor (authenticator app or
	// recovery code) before it is changed: an open session is not enough.
	import { errorMessage } from '#lib/i18n.ts';
	import CodeInput from '#lib/components/CodeInput.svelte';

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
	<CodeInput bind:value={code} recovery autofocus disabled={busy} label="Code actuel de l’application d’authentification" />
	{#if error}<div class="alert error" role="alert">{error}</div>{/if}
	<div class="row">
		<button type="submit" class="btnp" disabled={busy || code.trim() === ''}>{action}</button>
		<button type="button" class="btn" onclick={oncancel}>Annuler</button>
	</div>
</form>
