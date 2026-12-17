<script lang="ts">
	// Approval of a libreds-cli sign-in (libreds-cli ssh login shows the
	// address of this page with its code).
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { api, ApiError, type SSHDeviceRequest, type SSOStatus } from '#lib/api.ts';
	import { errorMessage, formatDate, relative } from '#lib/i18n.ts';
	import BrandFooter from '#lib/components/BrandFooter.svelte';
	import Logo from '#lib/components/Logo.svelte';

	let status = $state<SSOStatus>({ enabled: false });
	let code = $state(page.url.searchParams.get('code') ?? '');
	let req = $state<SSHDeviceRequest | null>(null);
	let principals = $state<string[]>([]);
	let error = $state('');
	let done = $state<{ ok: boolean; text: string } | null>(null);
	let busy = $state(false);

	$effect(() => {
		start();
	});

	async function start() {
		status = await api<SSOStatus>('GET', '/sign-in').catch(() => ({ enabled: false }));
		try {
			await api('GET', '/account');
		} catch (e) {
			if (e instanceof ApiError && (e.status === 401 || e.code === 'stage_required')) {
				const back = '/compte/ssh' + (code ? `?code=${encodeURIComponent(code)}` : '');
				goto(`/connexion?retour=${encodeURIComponent(back)}`, { replaceState: true });
				return;
			}
			error = errorMessage(e);
			return;
		}
		if (code) await lookup();
	}

	async function lookup(e?: SubmitEvent) {
		e?.preventDefault();
		error = '';
		req = null;
		try {
			req = await api<SSHDeviceRequest>('GET', `/account/ssh/device/${encodeURIComponent(code.trim())}`);
		} catch (err) {
			error = errorMessage(err);
		}
	}

	async function decide(approve: boolean) {
		if (!req) return;
		busy = true;
		error = '';
		try {
			if (approve) {
				const r = await api<{ principals: string[]; valid_before: string }>('POST', `/account/ssh/device/${encodeURIComponent(req.user_code)}/approve`);
				principals = r.principals;
				done = { ok: true, text: `Certificat délivré jusqu’au ${formatDate(r.valid_before)}. Revenez à votre terminal : la commande se termine d’elle-même.` };
			} else {
				await api('POST', `/account/ssh/device/${encodeURIComponent(req.user_code)}/deny`);
				done = { ok: false, text: 'Demande refusée : aucun certificat n’a été délivré.' };
			}
			req = null;
		} catch (err) {
			error = errorMessage(err);
		} finally {
			busy = false;
		}
	}
</script>

<svelte:head><title>Connexion SSH — {status.organization || 'LibreDS'}</title></svelte:head>

<div class="self">
	<header class="top">
		<div class="row" style="gap: 10px; flex-wrap: nowrap">
			<Logo />
			<span class="muted">Mon espace{status.organization ? ` ${status.organization}` : ''}</span>
		</div>
		<a class="btn sm" href="/compte">Mon espace</a>
	</header>

	<main class="body">
		<section class="card pad stack">
			<h1>Connexion SSH</h1>
			{#if done}
				<div class="alert {done.ok ? 'ok' : 'warn'}">{done.text}</div>
				{#if principals.length}<p class="muted small" style="margin: 0">Comptes : {principals.join(', ')}.</p>{/if}
			{:else if req}
				<p style="margin: 0">
					Une commande <b>libreds-cli</b> demande un certificat SSH à votre nom. Vérifiez que le code est bien celui affiché dans votre terminal.
				</p>
				<dl class="kv small">
					<dt>Code</dt><dd class="mono big">{req.user_code}</dd>
					<dt>Poste</dt><dd>{req.client_name || '—'}</dd>
					<dt>Adresse</dt><dd class="mono">{req.client_ip || '—'}</dd>
					<dt>Clé</dt><dd class="mono">{req.key_type} {req.fingerprint}</dd>
					<dt>Demandé</dt><dd>{relative(req.created_at)}</dd>
				</dl>
				<div class="alert warn small">Refusez si vous n’avez pas lancé cette commande vous-même : quelqu’un tenterait d’obtenir un accès à votre nom.</div>
				<div class="row">
					<button type="button" class="btnp" disabled={busy} onclick={() => decide(true)}>Autoriser</button>
					<button type="button" class="btn" disabled={busy} onclick={() => decide(false)}>Refuser</button>
				</div>
			{:else}
				<form class="stack" onsubmit={lookup}>
					<label class="field" style="max-width: 260px">Code affiché par libreds-cli
						<input class="inp mono" bind:value={code} placeholder="XXXX-XXXX" autocomplete="off" maxlength="12" required />
					</label>
					<div><button type="submit" class="btnp" disabled={!code.trim()}>Continuer</button></div>
				</form>
			{/if}
			{#if error}<div class="alert error">{error}</div>{/if}
		</section>
	</main>
	<div class="foot"><BrandFooter /></div>
</div>

<style>
	.self { min-height: 100vh; background: var(--bg); }
	.top { display: flex; justify-content: space-between; align-items: center; gap: 12px; padding: 12px 24px; background: var(--surface); border-bottom: 1px solid var(--border); }
	.foot { display: flex; justify-content: center; padding: 0 24px 24px; }
	.body { max-width: 640px; margin: 0 auto; padding: 24px; }
	.body h1 { margin: 0; font-size: 22px; }
	.kv { display: grid; grid-template-columns: max-content 1fr; gap: 8px 20px; margin: 0; }
	.kv dt { color: var(--muted); }
	.kv dd { margin: 0; overflow-wrap: anywhere; }
	.big { font-size: 18px; letter-spacing: 0.08em; }
	@media (max-width: 640px) { .top, .body { padding: 12px; } }
</style>
