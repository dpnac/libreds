<script lang="ts">
	// General settings: the organisation's name and the login format of new
	// accounts; what the installation and the configuration file fix.
	import { onMount } from 'svelte';
	import { ApiError, api, type InstanceSettings } from '#lib/api.ts';
	import { errorMessage, formatDate } from '#lib/i18n.ts';
	import { formatLogin } from '#lib/org.ts';
	import { can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';

	let settings = $state<InstanceSettings | null>(null);
	let error = $state('');
	let fieldErr = $state<Record<string, string>>({});
	let busy = $state(false);
	const canWrite = $derived(can('settings.write'));

	let name = $state('');
	let loginFormat = $state('');

	function fill(s: InstanceSettings) {
		settings = s;
		name = s.organization.name;
		loginFormat = s.organization.login_format;
	}
	onMount(async () => {
		try {
			fill(await api<InstanceSettings>('GET', '/settings'));
		} catch (err) {
			error = errorMessage(err);
		}
	});

	const dirty = $derived(!!settings && (name.trim() !== settings.organization.name || loginFormat !== settings.organization.login_format));
	const example = (f: string) => formatLogin(f, 'Camille', 'Bernard');

	async function save(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		try {
			fill(await api<InstanceSettings>('PUT', '/settings', { name: name.trim(), login_format: loginFormat }));
			fieldErr = {};
			error = '';
			toast('Paramètres enregistrés');
		} catch (err) {
			if (err instanceof ApiError && err.code === 'validation_failed') {
				fieldErr = (err.details?.fields ?? {}) as Record<string, string>;
				error = '';
			} else {
				error = errorMessage(err);
			}
		} finally {
			busy = false;
		}
	}

	function duration(min: number) {
		if (min % 60 === 0) return `${min / 60} h`;
		return min > 60 ? `${Math.floor(min / 60)} h ${min % 60} min` : `${min} min`;
	}
</script>

<svelte:head><title>Paramètres — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<div class="muted small">Administration / Paramètres</div>
		<h1>Paramètres</h1>
		<p>Organisation, conventions de nommage et réglages de l’instance.</p>
	</div>
</div>

{#if error}<div class="alert error" style="margin-bottom: 12px">{error}</div>{/if}

{#if settings}
	{@const o = settings.organization}
	<div class="cols">
		<section class="card pad stack main">
			<h2>Organisation</h2>
			<form class="stack" novalidate onsubmit={save}>
				<div class="g2">
					<label class="field">
						Nom de l’organisation
						<input class="inp" bind:value={name} maxlength="128" disabled={!canWrite} />
						<span class="muted small">Nom affiché par les applications d’authentification pour les TOTP enregistrés ensuite.</span>
						{#if fieldErr.name}<span class="ferr">nom obligatoire (128 caractères au plus)</span>{/if}
					</label>
					<label class="field">
						Format des identifiants
						<select class="inp" bind:value={loginFormat} disabled={!canWrite}>
							{#each settings.login_formats as f (f)}<option value={f}>{f} — {example(f)}</option>{/each}
						</select>
						<span class="muted small">Pour les comptes créés ensuite ; les identifiants existants ne changent pas.</span>
						{#if fieldErr.login_format}<span class="ferr">format inconnu</span>{/if}
					</label>
				</div>
				{#if canWrite}
					<div class="actions">
						<span class="muted small grow">Modifié le {formatDate(o.updated_at)}.</span>
						<button type="button" class="btn" disabled={busy || !dirty} onclick={() => settings && fill(settings)}>Annuler</button>
						<button type="submit" class="btnp" disabled={busy || !dirty}>Enregistrer</button>
					</div>
				{/if}
			</form>

			<h2 style="margin-top: 8px">Domaine</h2>
			<dl class="kv">
				<dt>Domaine Active Directory</dt>
				<dd><span class="mono">{o.ad_domain}</span> <span class="chip">Fixé à l’installation</span></dd>
				<dt>Royaume Kerberos</dt>
				<dd class="mono">{o.realm}</dd>
				<dt>Nom NetBIOS</dt>
				<dd class="mono">{o.netbios_name}</dd>
				<dt>Domaine de messagerie</dt>
				<dd><span class="mono">{o.mail_domain}</span> <span class="muted small">suffixe UPN public</span></dd>
				<dt>Adresses e-mail</dt>
				<dd><span class="mono">prenom.nom@{o.mail_domain}</span> <span class="muted small">(ex. {formatLogin('prenom.nom', 'Camille', 'Bernard')}@{o.mail_domain})</span></dd>
				<dt>Contrôleurs</dt>
				<dd><a href="/controllers">Contrôleurs de domaine</a></dd>
			</dl>
		</section>

		<section class="card pad stack side">
			<h2>Instance</h2>
			<dl class="kv">
				<dt>Version</dt>
				<dd class="mono">{settings.version}</dd>
				<dt>URL de la console</dt>
				<dd>{#if settings.public_url}<span class="mono">{settings.public_url}</span>{:else}<span class="muted">non définie</span>{/if}</dd>
				<dt>Durée de session</dt>
				<dd>{duration(settings.session_ttl_minutes)} au plus</dd>
				<dt>Inactivité</dt>
				<dd>déconnexion après {duration(settings.idle_timeout_minutes)}</dd>
				<dt>MFA des administrateurs</dt>
				<dd>{settings.require_totp ? 'Exigée' : 'Facultative'}</dd>
				<dt>Journal d’audit</dt>
				<dd>Conservé sans limite, non modifiable</dd>
			</dl>
			<p class="muted small" style="margin: 0">
				Ces valeurs viennent du fichier <span class="mono">/etc/libreds/libreds.yaml</span> (<span class="mono">http.public_url</span>,
				<span class="mono">auth.session_ttl</span>, <span class="mono">auth.idle_timeout</span>, <span class="mono">auth.require_totp</span>) ;
				redémarrez <span class="mono">libreds</span> après une modification. Les points d’entrée publics se règlent dans
				<a href="/endpoints">Points d’entrée</a>.
			</p>
		</section>
	</div>
{/if}

<style>
	.cols { display: flex; flex-wrap: wrap; gap: 20px; align-items: flex-start; }
	.main { flex: 3 1 480px; min-width: 0; }
	.side { flex: 2 1 300px; min-width: 0; }
	.g2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
	.ferr { color: var(--danger); font-size: 12px; font-weight: 400; }
	.actions { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; border-top: 1px solid var(--line); padding-top: 12px; }
	.grow { flex: 1 1 220px; }
	.kv { display: grid; grid-template-columns: minmax(140px, auto) 1fr; gap: 8px 16px; margin: 0; font-size: 14px; }
	.kv dt { color: var(--muted); }
	.kv dd { margin: 0; overflow-wrap: anywhere; }
	@media (max-width: 760px) {
		.g2 { grid-template-columns: minmax(0, 1fr); }
		.kv { grid-template-columns: minmax(0, 1fr); gap: 2px; }
		.kv dd { margin-bottom: 8px; }
		.actions button { flex: 1 1 auto; }
	}
</style>
