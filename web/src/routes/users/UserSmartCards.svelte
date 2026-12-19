<script lang="ts">
	// A user's smart cards in the user detail: enrollment code for a new
	// card or a renewal, suspend, resume, revoke.
	import { api, ApiError, type DirUser, type Smartcard, type SmartcardEnrollment, type SmartcardSettings } from '#lib/api.ts';
	import { errorMessage, formatDay, smartcardKinds, smartcardReasons, smartcardStatus } from '#lib/i18n.ts';
	import { can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';
	import Modal from '#lib/components/Modal.svelte';
	import SmartcardChange from '#lib/components/SmartcardChange.svelte';
	import SmartcardCode from '#lib/components/SmartcardCode.svelte';
	import SmartcardUnblockAdmin from '#lib/components/SmartcardUnblockAdmin.svelte';

	let { user }: { user: DirUser } = $props();

	let enabled = $state(false);
	let cards = $state<Smartcard[]>([]);
	let error = $state('');
	let enrollment = $state<SmartcardEnrollment | null>(null);
	let renewedKind = $state<Smartcard['card_kind'] | undefined>(undefined);
	let files = $state(false);
	let changing = $state<{ card: Smartcard; action: 'suspend' | 'revoke' } | null>(null);
	let unblocking = $state<Smartcard | null>(null);
	const canWrite = $derived(can('smartcards.write'));

	async function load(id: string) {
		if (!can('smartcards.read')) return;
		try {
			cards = (await api<{ cards: Smartcard[] }>('GET', `/users/${id}/smartcards`)).cards ?? [];
			enabled = true;
			files = (await api<SmartcardSettings>('GET', '/smartcards/settings').catch(() => null))?.allow_files ?? false;
			error = '';
		} catch (err) {
			enabled = !(err instanceof ApiError && err.code === 'smartcards_disabled');
			cards = [];
			if (enabled) error = errorMessage(err);
		}
	}
	$effect(() => {
		load(user.id);
	});

	async function newCode(renew?: Smartcard) {
		error = '';
		try {
			enrollment = await api<SmartcardEnrollment>('POST', `/users/${user.id}/smartcards/enrollments`, renew ? { renew_card: renew.id } : {});
			renewedKind = renew?.card_kind;
			await load(user.id);
		} catch (err) {
			error = errorMessage(err);
		}
	}
	async function resume(c: Smartcard) {
		error = '';
		try {
			await api('POST', `/smartcards/${c.id}/resume`);
			toast('Carte réactivée');
		} catch (err) {
			error = errorMessage(err);
		}
		await load(user.id);
	}
	const shown = $derived(cards.filter((c) => c.status !== 'revoked' || Date.now() - Date.parse(c.updated_at) < 90 * 86400e3));
</script>

{#if enabled}
	<div class="stack" style="gap: 8px">
		<div class="row" style="justify-content: space-between">
			<b class="small">Cartes à puce</b>
			{#if canWrite && !user.builtin && user.enabled}<button type="button" class="btn sm" onclick={() => newCode()}>Code d’enrôlement</button>{/if}
		</div>
		{#each shown as c (c.id)}
			{@const [label, cls] = smartcardStatus[c.status] ?? [c.status, '']}
			<div class="sc">
				<div class="sc-main">
					<div><b>{c.card_model || 'Carte'}</b> <span class="mono muted small">{smartcardKinds[c.card_kind] ?? c.card_kind} · n° {c.card_serial}</span> <span class="chip {cls}">{label}</span></div>
					<div class="muted small">
						{#if c.not_after}valable jusqu’au {formatDay(c.not_after)}{:else}enrôlement commencé le {formatDay(c.created_at)}{/if}
						{#if c.reason} · {smartcardReasons[c.reason] ?? c.reason}{/if}
						{#if c.enrolled_by} · par {c.enrolled_by}{/if}
					</div>
				</div>
				{#if canWrite}
					<div class="row" style="gap: 6px">
						{#if c.status === 'active'}
							<button type="button" class="lnk" onclick={() => newCode(c)}>Renouveler</button>
							{#if c.card_kind === 'piv'}<button type="button" class="lnk" onclick={() => (unblocking = c)}>Débloquer le PIN</button>{/if}
							<button type="button" class="lnk" onclick={() => (changing = { card: c, action: 'suspend' })}>Suspendre</button>
						{/if}
						{#if c.status === 'suspended'}<button type="button" class="lnk" onclick={() => resume(c)}>Réactiver</button>{/if}
						{#if c.status === 'active' || c.status === 'suspended'}<button type="button" class="lnk danger-t" onclick={() => (changing = { card: c, action: 'revoke' })}>Révoquer</button>{/if}
					</div>
				{/if}
			</div>
		{:else}
			<span class="muted small">Aucune. Ouverture de session Windows et Linux avec une carte ou une clé PIV et son code PIN.</span>
		{/each}
		{#if error}<div class="alert error">{error}</div>{/if}
	</div>
{/if}

{#if enrollment}
	<Modal title="Code d’enrôlement" onclose={() => (enrollment = null)}>
		<div class="stack">
			<SmartcardCode {enrollment} kind={renewedKind} {files} />
			<p class="muted small" style="margin: 0">
				À utiliser sur le poste d’enrôlement ou à transmettre à la personne (elle peut aussi l’obtenir elle-même dans Mon espace si
				l’enrôlement libre-service est activé).
			</p>
			<div class="row" style="justify-content: flex-end"><button type="button" class="btnp" onclick={() => (enrollment = null)}>Terminé</button></div>
		</div>
	</Modal>
{/if}

{#if changing}
	<SmartcardChange card={changing.card} action={changing.action} onclose={() => ((changing = null), load(user.id))} />
{/if}

{#if unblocking}
	<SmartcardUnblockAdmin card={unblocking} onclose={() => (unblocking = null)} />
{/if}

<style>
	.sc { display: flex; gap: 10px; align-items: center; justify-content: space-between; border: 1px solid var(--line); border-radius: 8px; padding: 8px 10px; flex-wrap: wrap; }
	.sc-main { min-width: 0; flex: 1 1 220px; }
	.danger-t { color: var(--danger); }
</style>
