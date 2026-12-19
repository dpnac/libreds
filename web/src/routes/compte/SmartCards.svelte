<script lang="ts">
	// Mon espace: the user's smart cards, a code to enroll or renew one
	// or a certificate file with libreds-cli (after a code of the second
	// factor), a lost card or file.
	import { onMount } from 'svelte';
	import { api, type AccountSmartcards, type Smartcard, type SmartcardEnrollment, type SmartcardUnblockCode as UnblockCode } from '#lib/api.ts';
	import { errorMessage, formatDay, smartcardReasons, smartcardStatus } from '#lib/i18n.ts';
	import CurrentCode from '#lib/components/CurrentCode.svelte';
	import Modal from '#lib/components/Modal.svelte';
	import SmartcardCode from '#lib/components/SmartcardCode.svelte';
	import SmartcardUnblockCode from '#lib/components/SmartcardUnblockCode.svelte';

	let data = $state<AccountSmartcards>({ enabled: false });
	let error = $state('');
	let asking = $state<{ renew?: Smartcard } | null>(null);
	let enrollment = $state<SmartcardEnrollment | null>(null);
	let renewedKind = $state<Smartcard['card_kind'] | undefined>(undefined);
	let lost = $state<Smartcard | null>(null);
	let unblockAsk = $state<Smartcard | null>(null);
	let unblock = $state<UnblockCode | null>(null);

	async function load() {
		data = await api<AccountSmartcards>('GET', '/account/smartcards').catch(() => ({ enabled: false }));
	}
	onMount(load);

	async function getCode(code: string) {
		enrollment = await api<SmartcardEnrollment>('POST', '/account/smartcards/enrollments', {
			current_code: code,
			...(asking?.renew ? { renew_card: asking.renew.id } : {})
		});
		renewedKind = asking?.renew?.card_kind;
		asking = null;
		await load();
	}
	async function getUnblock(code: string) {
		if (!unblockAsk) return;
		unblock = await api<UnblockCode>('POST', `/account/smartcards/${unblockAsk.id}/unblock`, { current_code: code });
		unblockAsk = null;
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
			{#if data.self_enroll && data.mfa}<button type="button" class="btn sm" onclick={() => (asking = {})}>{data.allow_files ? 'Enrôler une carte ou un fichier' : 'Enrôler une carte'}</button>{/if}
		</div>
		<p class="muted small" style="margin: 0">
			Une carte à puce ou une clé PIV (YubiKey, Nitrokey…) ouvre votre session Windows ou Linux avec son code PIN, sans mot de passe.
			{#if data.allow_files}Un fichier de certificat .p12 sur une clé USB sert à la connexion SSO, au Wi-Fi et à la signature des e-mails,
				pas à l’ouverture de session.{/if}
			{#if !data.self_enroll}Pour en enrôler une, demandez un code à votre administrateur.{:else if !data.mfa}Configurez d’abord la double authentification pour enrôler une carte vous-même.{/if}
		</p>
		{#each cards as c (c.id)}
			{@const [label, cls] = smartcardStatus[c.status] ?? [c.status, '']}
			<div class="item">
				<div>
					<b>{c.card_model || 'Carte'}</b> <span class="muted small mono">{c.card_kind === 'file' ? '' : 'n° '}{c.card_serial}</span>
					<span class="chip {cls}" style="margin-left: 6px">{label}</span>
					<div class="muted small">
						{#if c.not_after}Certificat valable jusqu’au {formatDay(c.not_after)}{/if}{#if c.reason} · {smartcardReasons[c.reason] ?? c.reason}{/if}
					</div>
				</div>
				{#if c.status === 'active' && data.self_enroll && data.mfa}
					<button type="button" class="btn sm" onclick={() => (asking = { renew: c })}>Renouveler</button>
				{/if}
				{#if c.status === 'active' && c.card_kind === 'piv' && data.self_unblock && data.mfa}
					<button type="button" class="btn sm" onclick={() => (unblockAsk = c)}>Code PIN oublié ou bloqué</button>
				{/if}
				{#if c.status === 'active' || c.status === 'suspended'}
					<button type="button" class="lnk danger-t" onclick={() => (lost = c)}>{c.card_kind === 'file' ? 'Fichier perdu ou copié' : 'Carte perdue'}</button>
				{/if}
			</div>
		{:else}
			<span class="muted small">Aucune carte.</span>
		{/each}
		{#if cards.some((c) => c.status === 'active' && c.card_kind !== 'file')}
			<p class="muted small" style="margin: 0">
				Code PIN oublié ou bloqué ?
				{#if data.self_unblock && data.mfa}Obtenez un code de déblocage ci-dessus (carte ou clé PIV).{:else if data.self_unblock}Configurez d’abord la double
					authentification, ou demandez un code de déblocage à votre administrateur.{:else}Demandez un code de déblocage à votre administrateur.{/if}
				Un token se débloque avec l’outil de son fabricant.
			</p>
		{/if}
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
			<SmartcardCode {enrollment} windowsLink="/api/v1/account/ssh/cli/windows" kind={renewedKind} files={data.allow_files} />
			<div class="row" style="justify-content: flex-end"><button type="button" class="btnp" onclick={() => (enrollment = null)}>Terminé</button></div>
		</div>
	</Modal>
{/if}

{#if unblockAsk}
	<Modal title="Débloquer le code PIN" onclose={() => (unblockAsk = null)}>
		<div class="stack">
			<p class="small" style="margin: 0">
				Confirmez avec votre double authentification : un code de déblocage à usage unique sera affiché, pour choisir un nouveau code PIN
				sur le poste où la carte est insérée.
			</p>
			<CurrentCode action="Obtenir le code" onsubmit={getUnblock} oncancel={() => (unblockAsk = null)} />
		</div>
	</Modal>
{/if}

{#if unblock}
	<Modal title="Code de déblocage" onclose={() => (unblock = null)}>
		<div class="stack">
			<SmartcardUnblockCode {unblock} windowsLink="/api/v1/account/ssh/cli/windows" />
			<div class="row" style="justify-content: flex-end"><button type="button" class="btnp" onclick={() => (unblock = null)}>Terminé</button></div>
		</div>
	</Modal>
{/if}

{#if lost}
	<Modal title={lost.card_kind === 'file' ? 'Fichier perdu ou copié' : 'Carte perdue'} onclose={() => (lost = null)}>
		<div class="stack">
			<p style="margin: 0">
				{#if lost.card_kind === 'file'}
					Le fichier de certificat <span class="mono">{lost.card_serial}</span> sera <b>révoqué définitivement</b> : il ne servira plus, même
					retrouvé, ni ses copies. Un nouveau fichier devra être créé.
				{:else}
					La carte <b>{lost.card_model}</b> n° <span class="mono">{lost.card_serial}</span> sera <b>révoquée définitivement</b> : elle n’ouvrira plus
					de session, même retrouvée. Une nouvelle carte devra être enrôlée.
				{/if}
			</p>
			<div class="row" style="justify-content: flex-end">
				<button type="button" class="btn" onclick={() => (lost = null)}>Annuler</button>
				<button type="button" class="btn danger" onclick={declareLost}>{lost.card_kind === 'file' ? 'Révoquer le fichier' : 'Révoquer la carte'}</button>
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
