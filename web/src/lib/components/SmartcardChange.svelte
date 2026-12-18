<script lang="ts">
	// Suspends or revokes a smart card (with its reason).
	import { untrack } from 'svelte';
	import { api, type Smartcard } from '#lib/api.ts';
	import { errorMessage, smartcardRevokeReasons } from '#lib/i18n.ts';
	import { toast } from '#lib/toast.svelte.ts';
	import Modal from '#lib/components/Modal.svelte';

	let { card, action, onclose }: { card: Smartcard; action: 'suspend' | 'revoke'; onclose: (changed: boolean) => void } = $props();

	let reason = $state(untrack(() => action) === 'revoke' ? 'key_compromise' : '');
	let error = $state('');
	let busy = $state(false);

	async function submit(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		try {
			await api('POST', `/smartcards/${card.id}/${action}`, { reason: reason.trim() });
			toast(action === 'revoke' ? 'Carte révoquée' : 'Carte suspendue');
			onclose(true);
		} catch (err) {
			error = errorMessage(err);
		} finally {
			busy = false;
		}
	}
</script>

<Modal title={action === 'revoke' ? 'Révoquer la carte' : 'Suspendre la carte'} onclose={() => onclose(false)}>
	<form class="stack" onsubmit={submit}>
		<p class="small" style="margin: 0">
			{#if action === 'revoke'}
				La carte de <b>{card.login}</b> n° <span class="mono">{card.card_serial}</span> est révoquée <b>définitivement</b>. Rendue, elle
				pourra être enrôlée de nouveau.
			{:else}
				La carte de <b>{card.login}</b> n° <span class="mono">{card.card_serial}</span> n’ouvre plus de session jusqu’à sa réactivation.
			{/if}
			La liste de révocation parvient aux contrôleurs et aux postes en quelques minutes.
		</p>
		{#if action === 'revoke'}
			<label class="field">Motif
				<select class="inp" bind:value={reason}>
					{#each smartcardRevokeReasons as [key, label] (key)}<option value={key}>{label}</option>{/each}
				</select>
			</label>
		{:else}
			<label class="field">Motif (facultatif)<input class="inp" bind:value={reason} maxlength="200" placeholder="Oubliée, en attente…" /></label>
		{/if}
		{#if error}<div class="alert error">{error}</div>{/if}
		<div class="row" style="justify-content: flex-end">
			<button type="button" class="btn" onclick={() => onclose(false)}>Annuler</button>
			<button type="submit" class={action === 'revoke' ? 'btn danger' : 'btnp'} disabled={busy}>{action === 'revoke' ? 'Révoquer' : 'Suspendre'}</button>
		</div>
	</form>
</Modal>
