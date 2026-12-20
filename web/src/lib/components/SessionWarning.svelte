<script lang="ts">
	// Warns a signed-in administrator before the console session ends: a
	// window with a countdown, and a tab title that alternates with the
	// time left, 15 minutes before the end. The idle timeout is pushed back
	// in one click; the lifetime only with the authenticator code (the
	// password for an account without one), which starts a full lifetime
	// again.
	import { onMount } from 'svelte';
	import { ApiError, api, lastApiAnswer, type Session } from '#lib/api.ts';
	import { errorMessage } from '#lib/i18n.ts';
	import { auth, forgetSignIn, refresh, sessionEnded } from '#lib/session.svelte.ts';
	import CodeInput from './CodeInput.svelte';

	const warnBefore = 15 * 60 * 1000;
	// The server notes activity at most once a minute: the idle end is
	// counted from a minute earlier to be sure.
	const touchMargin = 60 * 1000;
	// Lifetime warning put off with « Plus tard »: shown again 2 minutes
	// before the end.
	const remindAt = 2 * 60 * 1000;
	// Another tab extended the session: its new end.
	const extendedKey = 'libreds:session-end';

	let now = $state(Date.now());
	let activity = $state(lastApiAnswer());
	let laterFor = $state('');
	let proof = $state('');
	let busy = $state(false);
	let error = $state('');
	let dialog = $state<HTMLDialogElement | null>(null);

	const session = $derived(auth.session?.stage === 'full' ? auth.session : null);
	const warning = $derived.by(() => {
		const s = session;
		if (!s) return null;
		const lifeEnd = Date.parse(s.expires_at) || Infinity;
		const idle = s.idle_timeout_seconds * 1000;
		const idleEnd = idle > 0 ? activity + idle - touchMargin : Infinity;
		const cause: 'idle' | 'lifetime' = idleEnd < lifeEnd ? 'idle' : 'lifetime';
		const end = Math.min(lifeEnd, idleEnd);
		const span = cause === 'idle' ? Math.min(warnBefore, idle / 2) : warnBefore;
		const left = end - now;
		if (!Number.isFinite(left) || left > span || left <= 0) return null;
		return { cause, left, end: s.expires_at };
	});
	const open = $derived(!!warning && !(warning.cause === 'lifetime' && laterFor === warning.end && warning.left > remindAt));

	function clock(ms: number): string {
		const t = Math.max(0, Math.ceil(ms / 1000));
		return `${Math.floor(t / 60)}:${String(t % 60).padStart(2, '0')}`;
	}

	// Tab title: alternates with the countdown while a warning is due, the
	// page's own title is put back afterwards (a page may change it meanwhile).
	let baseTitle = '';
	let written = '';
	$effect(() => {
		const st = warning;
		if (!st) {
			if (written && document.title === written) document.title = baseTitle;
			written = '';
			return;
		}
		if (document.title !== written) baseTitle = document.title;
		const odd = Math.floor(now / 1000) % 2 === 1;
		written = odd ? `⏳ ${clock(st.left)} · Session bientôt fermée` : baseTitle;
		document.title = written;
	});

	$effect(() => {
		if (!dialog) return;
		if (open && !dialog.open) {
			error = '';
			proof = '';
			dialog.showModal();
		} else if (!open && dialog.open) {
			dialog.close();
		}
	});

	onMount(() => {
		const timer = setInterval(() => {
			now = Date.now();
			activity = lastApiAnswer();
		}, 1000);
		const onStorage = (e: StorageEvent) => {
			if (e.key !== extendedKey || !e.newValue || !auth.session) return;
			const [user, end] = e.newValue.split(' ');
			if (user === auth.session.account.username && Date.parse(end) > Date.parse(auth.session.expires_at)) auth.session.expires_at = end;
		};
		window.addEventListener('storage', onStorage);
		return () => {
			clearInterval(timer);
			window.removeEventListener('storage', onStorage);
			if (written && document.title === written) document.title = baseTitle;
		};
	});

	async function extend(body: { proof?: string }) {
		busy = true;
		error = '';
		try {
			const s = await api<Session>('POST', '/auth/session/extend', body);
			auth.session = s;
			activity = lastApiAnswer();
			laterFor = '';
			proof = '';
			try {
				localStorage.setItem(extendedKey, `${s.account.username} ${s.expires_at}`);
			} catch {
				// Storage unavailable: the other tabs learn it at their next call.
			}
		} catch (err) {
			proof = '';
			if (err instanceof ApiError && err.status === 401) {
				// Too many wrong codes: the server ended the session.
				dialog?.close();
				sessionEnded();
				return;
			}
			error = errorMessage(err);
		} finally {
			busy = false;
		}
	}

	function submit(e: SubmitEvent) {
		e.preventDefault();
		if (!proof.trim() || busy) return;
		extend({ proof: proof.trim() });
	}

	async function logout() {
		dialog?.close();
		forgetSignIn();
		await api('POST', '/auth/logout').catch(() => {});
		await refresh();
	}

	function later() {
		if (warning) laterFor = warning.end;
	}

	const hours = $derived(session ? Math.round(session.session_ttl_seconds / 360) / 10 : 0);
</script>

<dialog
	bind:this={dialog}
	class="warn"
	aria-labelledby="session-warning-title"
	oncancel={(e) => {
		// Escape: « Plus tard » for the lifetime, « Rester connecté » for
		// the idle timeout.
		e.preventDefault();
		if (warning?.cause === 'lifetime') later();
		else if (warning) extend({});
	}}
>
	{#if warning}
		<div class="head">
			<h2 id="session-warning-title">Votre session va se fermer</h2>
			<div class="count mono" aria-live="off">{clock(warning.left)}</div>
		</div>
		{#if warning.cause === 'idle'}
			<p>
				Aucune activité depuis un moment : la console vous déconnectera dans
				<strong>{clock(warning.left)}</strong>. Les modifications non enregistrées seraient perdues.
			</p>
			{#if error}<div class="alert error">{error}</div>{/if}
			<div class="actions">
				<button type="button" class="btn" onclick={logout} disabled={busy}>Se déconnecter</button>
				<!-- svelte-ignore a11y_autofocus -->
				<button type="button" class="btnp" onclick={() => extend({})} disabled={busy} autofocus>Rester connecté</button>
			</div>
		{:else}
			<p>
				Votre session atteint sa durée maximale dans <strong>{clock(warning.left)}</strong>.
				{#if session?.account.totp_enabled}
					Saisissez un code de votre application d’authentification pour la prolonger de {hours} h.
				{:else}
					Saisissez votre mot de passe pour la prolonger de {hours} h.
				{/if}
			</p>
			<form class="stack" onsubmit={submit} novalidate>
				{#if session?.account.totp_enabled}
					<CodeInput bind:value={proof} recovery autofocus disabled={busy} />
				{:else}
					<label class="field">
						Mot de passe
						<!-- svelte-ignore a11y_autofocus -->
						<input class="inp" type="password" bind:value={proof} autocomplete="current-password" disabled={busy} autofocus />
					</label>
				{/if}
				{#if error}<div class="alert error">{error}</div>{/if}
				<div class="actions">
					<button type="button" class="btn" onclick={logout} disabled={busy}>Se déconnecter</button>
					<span class="grow"></span>
					<button type="button" class="btn" onclick={later} disabled={busy}>Plus tard</button>
					<button type="submit" class="btnp" disabled={busy || !proof.trim()}>Prolonger</button>
				</div>
			</form>
		{/if}
	{/if}
</dialog>

<style>
	dialog.warn { border: 1px solid var(--border); border-radius: 14px; padding: 22px; width: min(480px, calc(100vw - 32px)); color: var(--text); }
	dialog.warn::backdrop { background: rgba(15, 23, 42, .45); }
	.head { display: flex; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 10px; }
	h2 { margin: 0; }
	.count { font-size: 22px; font-weight: 600; color: var(--warning, #b45309); font-variant-numeric: tabular-nums; }
	p { margin: 0 0 14px; }
	.actions { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: 8px; margin-top: 4px; }
	.grow { flex: 1; }
	.alert { margin-bottom: 10px; }
	@media (max-width: 480px) {
		.grow { display: none; }
		.actions button { flex: 1 1 40%; }
	}
</style>
