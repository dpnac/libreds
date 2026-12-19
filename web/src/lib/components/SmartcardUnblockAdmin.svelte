<script lang="ts">
	// An administrator gives a one-time PIN unblock code for a PIV card.
	import { api, type Smartcard, type SmartcardUnblockCode as Code } from '#lib/api.ts';
	import { errorMessage } from '#lib/i18n.ts';
	import Modal from './Modal.svelte';
	import SmartcardUnblockCode from './SmartcardUnblockCode.svelte';

	let { card, onclose }: { card: Smartcard; onclose: () => void } = $props();

	let unblock = $state<Code | null>(null);
	let error = $state('');
	let busy = $state(false);

	async function getCode() {
		busy = true;
		error = '';
		try {
			unblock = await api<Code>('POST', `/smartcards/${card.id}/unblock`);
		} catch (err) {
			error = errorMessage(err);
		}
		busy = false;
	}
</script>

<Modal title="Débloquer le code PIN" {onclose}>
	<div class="stack">
		{#if unblock}
			<SmartcardUnblockCode {unblock} />
			<p class="muted small" style="margin: 0">
				À transmettre à la personne après avoir vérifié son identité (elle peut aussi l’obtenir elle-même dans Mon espace si le déblocage
				libre-service est activé).
			</p>
			<div class="row" style="justify-content: flex-end"><button type="button" class="btnp" onclick={onclose}>Terminé</button></div>
		{:else}
			<p style="margin: 0">
				Code PIN oublié ou bloqué sur la carte <b>{card.card_model || 'PIV'}</b> n° <span class="mono">{card.card_serial}</span> de
				<b>{card.login}</b> : un code de déblocage à usage unique (15 minutes) sera affiché, pour <code>libreds-cli smartcard unblock</code>.
				Les codes de déblocage non utilisés de cette carte sont annulés.
			</p>
			{#if error}<div class="alert error">{error}</div>{/if}
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={onclose}>Annuler</button>
				<button type="button" class="btnp" disabled={busy} onclick={getCode}>Obtenir le code</button>
			</div>
		{/if}
	</div>
</Modal>
