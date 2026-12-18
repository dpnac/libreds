<script lang="ts">
	// Mon espace: the user's smart cards, a code to enroll or renew one
	// with libreds-cli (after a code of the second factor), a lost card.
	import { onMount } from 'svelte';
	import { api, type AccountSmartcards, type Smartcard, type SmartcardEnrollment } from '#lib/api.ts';
	import { errorMessage, formatDay, smartcardReasons, smartcardStatus } from '#lib/i18n.ts';
	import CurrentCode from '#lib/components/CurrentCode.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import SmartcardCode from '#lib/components/SmartcardCode.svelte';

	let data = $state<AccountSmartcards>({ enabled: false });
	let error = $state('');
	let asking = $state<{ renew?: Smartcard } | null>(null);
	let enrollment = $state<SmartcardEnrollment | null>(null);
	let lost = $state<Smartcard | null>(null);

	async function load() {
		data = await api<AccountSmartcards>('GET', '/account/smartcards').catch(() => ({ enabled: false }));
	}
	onMount(load);

	async function getCode(code: string) {
		enrollment = await api<SmartcardEnrollment>('POST', '/account/smartcards/enrollments', {
			current_code: code,
			...(asking?.renew ? { renew_card: asking.renew.id } : {})
		});
		asking = null;
		await load();
	}
	async function declareLost() {
		if (!lost) return;
		try {
			await api('POST', `/account/smartcards/${lost.id}/revoke`);
			lost = null;
			error = '';
		} catch (err) {
			error = errorMessage(err);
			lost = null;
		}
		await load();
	}
	const cards = $derived((data.cards ?? []).filter((c) => c.status !== 'pending'));
</script>

{#if data.enabled}
	<section class="card pad stack wide" aria-label="Cartes à puce">
		<div class="row" style="justify-content: space-between">
			<h2>Cartes à puce</h2>
			{#if data.self_enroll && data.mfa}<button type="button" class="btn sm" onclick={() => (asking = {})}>Enrôler une carte</button>{/if}
		</div>
		<p class="muted small" style="margin: 0">
			Une carte à puce ou une clé PIV (YubiKey, Nitrokey…) ouvre votre session Windows ou Linux avec son code PIN, sans mot de passe.
			{#if !data.self_enroll}Pour en enrôler une, demandez un code à votre administrateur.{:else if !data.mfa}Configurez d’abord la double authentification pour enrôler une carte vous-même.{/if}
		</p>
		{#each cards as c (c.id)}
			{@const [label, cls] = smartcardStatus[c.status] ?? [c.status, '']}
			<div class="item">
				<div>
					<b>{c.card_model || 'Carte'}</b> <span class="muted small mono">n° {c.card_serial}</span>
					<span class="chip {cls}" style="margin-left: 6px">{label}</span>
					<div class="muted small">
						{#if c.not_after}Certificat valable jusqu’au {formatDay(c.not_after)}{/if}{#if c.reason} · {smartcardReasons[c.reason] ?? c.reason}{/if}
					</div>
				</div>
				{#if c.status === 'active' && data.self_enroll && data.mfa}
					<button type="button" class="btn sm" onclick={() => (asking = { renew: c })}>Renouveler</button>
				{/if}
				{#if c.status === 'active' || c.status === 'suspended'}
					<button type="button" class="lnk danger-t" onclick={() => (lost = c)}>Carte perdue</button>
				{/if}
			</div>
		{:else}
			<span class="muted small">Aucune carte.</span>
		{/each}
		{#if error}<div class="alert error">{error}</div>{/if}
	</section>
{/if}

{#if asking}
	<Modal title={asking.renew ? 'Renouveler la carte' : 'Enrôler une carte'} onclose={() => (asking = null)}>
		<div class="stack">
			<p class="small" style="margin: 0">Confirmez avec votre double authentification : un code d’enrôlement à usage unique sera affiché.</p>
			<CurrentCode action="Obtenir le code" onsubmit={getCode} oncancel={() => (asking = null)} />
		</div>
	</Modal>
{/if}

{#if enrollment}
	<Modal title="Code d’enrôlement" onclose={() => (enrollment = null)}>
		<div class="stack">
			<SmartcardCode {enrollment} windowsLink="/api/v1/account/ssh/cli/windows" />
			<div class="row" style="justify-content: flex-end"><button type="button" class="btnp" onclick={() => (enrollment = null)}>Terminé</button></div>
		</div>
	</Modal>
{/if}

{#if lost}
	<Modal title="Carte perdue" onclose={() => (lost = null)}>
		<div class="stack">
			<p style="margin: 0">
				La carte <b>{lost.card_model}</b> n° <span class="mono">{lost.card_serial}</span> sera <b>révoquée définitivement</b> : elle n’ouvrira plus
				de session, même retrouvée. Une nouvelle carte devra être enrôlée.
			</p>
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (lost = null)}>Annuler</button>
				<button type="button" class="btn danger" onclick={declareLost}>Révoquer la carte</button>
			</div>
		</div>
	</Modal>
{/if}

<style>
	.wide { grid-column: 1 / -1; }
	.item { display: flex; align-items: center; gap: 12px; padding: 10px 0; border-top: 1px solid var(--line); flex-wrap: wrap; }
	.item > div { flex: 1 1 200px; }
	.danger-t { color: var(--danger); }
</style>
