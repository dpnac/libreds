<script lang="ts">
	// Branding: name, logo, colours, background, texts and links of the
	// sign-in pages, Mon espace and the console, with a live preview.
	import { api, type Branding, type BrandingLink } from '#lib/api.ts';
	import { branding, contrastWithWhite, empty, setBranding } from '#lib/branding.svelte.ts';
	import { dirErrorText } from '#lib/directory.ts';
	import { formatDate } from '#lib/i18n.ts';
	import { can } from '#lib/session.svelte.ts';
	import { toast } from '#lib/toast.svelte.ts';

	const write = $derived(can('settings.write'));
	const defaultPrimary = '#3b5bdb';
	const defaultHelp = 'Mot de passe oublié ? Contactez votre administrateur.';
	const maxLogo = 256 * 1024;
	const maxBackground = 2 * 1024 * 1024;

	let saved = $state<Branding>(empty);
	let loaded = $state(false);
	let error = $state('');
	let busy = $state(false);

	let name = $state('');
	let primary = $state('');
	let bgColor = $state('');
	let welcome = $state('');
	let help = $state('');
	let footer = $state('');
	let links = $state<BrandingLink[]>([]);
	// Images: undefined = unchanged, '' = removed, data URL = new.
	let logo = $state<string | undefined>(undefined);
	let background = $state<string | undefined>(undefined);

	$effect(() => {
		api<Branding>('GET', '/branding')
			.then((b) => {
				saved = { ...empty, ...b };
				reset();
				loaded = true;
			})
			.catch((e) => (error = dirErrorText(e)));
	});

	function reset() {
		name = saved.display_name;
		primary = saved.primary_color;
		bgColor = saved.background_color;
		welcome = saved.welcome_text;
		help = saved.help_text;
		footer = saved.footer;
		links = saved.links.map((l) => ({ ...l }));
		logo = background = undefined;
		error = '';
	}

	const logoSrc = $derived(logo === undefined ? saved.logo_url : logo || undefined);
	const backgroundSrc = $derived(background === undefined ? saved.background_url : background || undefined);
	const ratio = $derived(primary ? contrastWithWhite(primary) : contrastWithWhite(defaultPrimary));
	const lowContrast = $derived(!!primary && ratio < 4.5);
	const dirty = $derived(
		name !== saved.display_name ||
			primary !== saved.primary_color ||
			bgColor !== saved.background_color ||
			welcome !== saved.welcome_text ||
			help !== saved.help_text ||
			footer !== saved.footer ||
			JSON.stringify(links) !== JSON.stringify(saved.links) ||
			logo !== undefined ||
			background !== undefined
	);

	function pick(e: Event, max: number, types: string[], set: (v: string) => void) {
		const input = e.currentTarget as HTMLInputElement;
		const f = input.files?.[0];
		input.value = '';
		if (!f) return;
		error = '';
		if (!types.includes(f.type)) {
			error = `Format non pris en charge (${f.type || 'inconnu'}).`;
			return;
		}
		if (f.size > max) {
			error = `Image trop lourde : ${Math.round(f.size / 1024)} Ko (${Math.round(max / 1024)} Ko au plus).`;
			return;
		}
		const rd = new FileReader();
		rd.onload = () => set(String(rd.result));
		rd.readAsDataURL(f);
	}

	async function save(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		busy = true;
		const body: Record<string, unknown> = {
			display_name: name,
			primary_color: primary,
			background_color: bgColor,
			welcome_text: welcome,
			help_text: help,
			footer,
			links: links.filter((l) => l.label.trim() || l.url.trim())
		};
		if (logo !== undefined) body.logo = logo;
		if (background !== undefined) body.background = background;
		try {
			const b = await api<Branding>('PUT', '/branding', body);
			saved = { ...empty, ...b };
			reset();
			setBranding(saved);
			toast('Personnalisation enregistrée');
		} catch (err) {
			error = dirErrorText(err);
		} finally {
			busy = false;
		}
	}

	const previewStyle = $derived(
		[
			`--primary: ${primary || defaultPrimary}`,
			`--link: ${primary || defaultPrimary}`,
			`background-color: ${bgColor || 'var(--bg)'}`,
			backgroundSrc ? `background-image: url("${backgroundSrc}")` : ''
		]
			.filter(Boolean)
			.join('; ')
	);
</script>

<svelte:head><title>Personnalisation — LibreDS</title></svelte:head>

<div class="page-head">
	<div>
		<h1>Personnalisation</h1>
		<p>Nom, logo, couleurs, fond, textes et liens des pages de connexion, de Mon espace et de la console.</p>
	</div>
</div>

{#if !loaded && !error}
	<p class="muted" aria-busy="true">Chargement…</p>
{:else}
	<div class="cols">
		<form class="card pad stack" onsubmit={save}>
			<h2>Identité</h2>
			<label class="field"
				>Nom affiché <input class="inp" bind:value={name} maxlength="60" placeholder="LibreDS" disabled={!write} />
				<span class="muted small">À côté du logo, sur les pages de connexion, Mon espace et la console. Laissez vide si votre logo contient déjà le nom.</span></label
			>
			<div class="field">
				<span>Logo</span>
				<div class="row" style="gap: 10px; flex-wrap: wrap">
					{#if logoSrc}<span class="thumb"><img src={logoSrc} alt="Logo actuel" /></span>{:else}<span class="muted small">Logo LibreDS</span>{/if}
					{#if write}
						<label class="btn file"
							>Choisir une image<input
								type="file"
								accept="image/png,image/jpeg,image/webp,image/svg+xml"
								onchange={(e) => pick(e, maxLogo, ['image/png', 'image/jpeg', 'image/webp', 'image/svg+xml'], (v) => (logo = v))}
							/></label
						>
						{#if logoSrc}<button type="button" class="btn" onclick={() => (logo = '')}>Retirer</button>{/if}
					{/if}
				</div>
				<span class="muted small">PNG, JPEG, WebP ou SVG (sans script), 256 Ko au plus. Hauteur affichée : 32 pixels.</span>
			</div>

			<h2>Couleurs et fond</h2>
			<div class="field">
				<span>Couleur principale (boutons et liens)</span>
				<div class="row" style="gap: 8px">
					<input type="color" value={primary || defaultPrimary} oninput={(e) => (primary = e.currentTarget.value)} disabled={!write} aria-label="Couleur principale" />
					<input class="inp mono hex" bind:value={primary} placeholder={defaultPrimary} disabled={!write} aria-label="Code de la couleur principale" />
					{#if primary && write}<button type="button" class="lnk" onclick={() => (primary = '')}>Par défaut</button>{/if}
				</div>
				{#if lowContrast}
					<span class="small bad">Contraste avec le texte blanc : {ratio.toFixed(1)}:1. Choisissez une couleur plus foncée (4,5:1 au moins).</span>
				{:else}
					<span class="muted small">Contraste avec le texte blanc : {ratio.toFixed(1)}:1.</span>
				{/if}
			</div>
			<div class="field">
				<span>Fond des pages de connexion</span>
				<div class="row" style="gap: 8px">
					<input type="color" value={bgColor || '#f5f6f8'} oninput={(e) => (bgColor = e.currentTarget.value)} disabled={!write} aria-label="Couleur de fond" />
					<input class="inp mono hex" bind:value={bgColor} placeholder="#f5f6f8" disabled={!write} aria-label="Code de la couleur de fond" />
					{#if bgColor && write}<button type="button" class="lnk" onclick={() => (bgColor = '')}>Par défaut</button>{/if}
				</div>
				<div class="row" style="gap: 10px; flex-wrap: wrap">
					{#if backgroundSrc}<span class="thumb wide"><img src={backgroundSrc} alt="Fond actuel" /></span>{/if}
					{#if write}
						<label class="btn file"
							>Image de fond<input
								type="file"
								accept="image/png,image/jpeg,image/webp"
								onchange={(e) => pick(e, maxBackground, ['image/png', 'image/jpeg', 'image/webp'], (v) => (background = v))}
							/></label
						>
						{#if backgroundSrc}<button type="button" class="btn" onclick={() => (background = '')}>Retirer</button>{/if}
					{/if}
				</div>
				<span class="muted small">PNG, JPEG ou WebP, 2 Mo au plus, recadrée pour couvrir la page.</span>
			</div>

			<h2>Textes</h2>
			<label class="field"
				>Message d’accueil <textarea class="inp" rows="3" bind:value={welcome} maxlength="500" disabled={!write}></textarea>
				<span class="muted small">Au-dessus du formulaire de connexion (SSO et console).</span></label
			>
			<label class="field"
				>Texte d’aide <textarea class="inp" rows="2" bind:value={help} maxlength="300" placeholder={defaultHelp} disabled={!write}></textarea>
				<span class="muted small">Sous le formulaire de connexion du SSO, à la place du texte par défaut.</span></label
			>
			<label class="field"
				>Pied de page <textarea class="inp" rows="2" bind:value={footer} maxlength="300" disabled={!write}></textarea></label
			>

			<h2>Liens</h2>
			<p class="muted small" style="margin: 0">Sous les pages de connexion et en bas de Mon espace : support, mentions légales… (4 au plus, https:// ou mailto:).</p>
			{#each links as l, i (i)}
				<div class="row link" style="gap: 8px">
					<input class="inp" bind:value={l.label} maxlength="40" placeholder="Libellé" aria-label="Libellé du lien {i + 1}" disabled={!write} />
					<input class="inp mono" bind:value={l.url} placeholder="https://support.entreprise.fr" aria-label="Adresse du lien {i + 1}" disabled={!write} />
					{#if write}<button type="button" class="lnk danger-text" onclick={() => (links = links.filter((_, j) => j !== i))}>Retirer</button>{/if}
				</div>
			{/each}
			{#if write && links.length < 4}
				<div><button type="button" class="btn" onclick={() => (links = [...links, { label: '', url: '' }])}>+ Ajouter un lien</button></div>
			{/if}

			{#if error}<div class="alert error" role="alert">{error}</div>{/if}
			{#if write}
				<div class="row">
					<button type="submit" class="btnp" disabled={busy || !dirty || lowContrast}>Enregistrer</button>
					<button type="button" class="btn" disabled={!dirty} onclick={reset}>Annuler les changements</button>
				</div>
			{/if}
			{#if saved.updated_at && saved.updated_by}
				<p class="muted small" style="margin: 0">Modifié le {formatDate(saved.updated_at)} par {saved.updated_by}.</p>
			{/if}
		</form>

		<section class="preview-col">
			<h2 class="small muted" style="margin: 0 0 8px">Aperçu de la page de connexion</h2>
			<div class="preview" style={previewStyle}>
				<div class="pcard">
					<div class="plogo">
						{#if logoSrc}<span class="pimg"><img src={logoSrc} alt="" /></span>{:else}<span class="pmark"></span>{/if}
						{#if name || !logoSrc}<b>{name || 'LibreDS'}</b>{/if}
					</div>
					<b class="ptitle">Connexion</b>
					{#if welcome}<p class="pwelcome">{welcome}</p>{/if}
					<span class="pfield"></span>
					<span class="pfield"></span>
					<span class="pbtn">Se connecter</span>
					<span class="phelp">{help || defaultHelp}</span>
				</div>
				{#if links.some((l) => l.label) || footer}
					<div class="pfoot">
						{#if links.some((l) => l.label)}<div class="plinks">{#each links.filter((l) => l.label) as l, i (i)}<span>{l.label}</span>{/each}</div>{/if}
						{#if footer}<span>{footer}</span>{/if}
					</div>
				{/if}
			</div>
			{#if branding.value.display_name !== saved.display_name}<span class="muted small">Rechargez la page pour voir le nom dans la barre latérale.</span>{/if}
		</section>
	</div>
{/if}

<style>
	.cols { display: grid; grid-template-columns: minmax(0, 3fr) minmax(280px, 2fr); gap: 24px; align-items: start; }
	@media (max-width: 900px) { .cols { grid-template-columns: 1fr; } }
	h2 { font-size: 16px; margin: 6px 0 0; }
	div.field { font-size: 13px; font-weight: 500; display: flex; flex-direction: column; gap: 6px; }
	.field .small { font-weight: 400; }
	.hex { width: 110px; }
	input[type='color'] { width: 40px; height: 36px; padding: 2px; border: 1px solid var(--border-strong); border-radius: 8px; background: var(--surface); }
	.file { position: relative; overflow: hidden; }
	.file input { position: absolute; inset: 0; opacity: 0; cursor: pointer; }
	.thumb { display: inline-flex; align-items: center; justify-content: center; height: 40px; padding: 4px 8px; border: 1px solid var(--border); border-radius: 8px; background: #fff; }
	.thumb img { max-height: 32px; max-width: 160px; }
	.thumb.wide img { max-height: 32px; max-width: 120px; object-fit: cover; }
	.link .inp:first-child { flex: 1 1 140px; }
	.link .inp:nth-child(2) { flex: 2 1 220px; }
	.bad { color: var(--danger); }
	.danger-text { color: var(--danger); }
	.preview-col { position: sticky; top: 16px; }
	.preview { border: 1px solid var(--border); border-radius: 12px; padding: 28px 16px; display: flex; flex-direction: column; align-items: center; gap: 10px; background-size: cover; background-position: center; min-height: 380px; justify-content: center; }
	.pcard { width: 100%; max-width: 280px; background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 18px; display: flex; flex-direction: column; gap: 9px; box-shadow: 0 1px 3px rgb(16 24 40 / 8%); }
	.plogo { display: flex; align-items: center; gap: 8px; font-size: 13px; }
	.pmark { width: 22px; height: 22px; border-radius: 6px; background: var(--primary); }
	.pimg img { max-height: 22px; max-width: 110px; display: block; }
	.ptitle { font-size: 16px; }
	.pwelcome { margin: 0; font-size: 12px; white-space: pre-line; }
	.pfield { height: 26px; border: 1px solid var(--border-strong); border-radius: 6px; }
	.pbtn { background: var(--primary); color: #fff; border-radius: 6px; text-align: center; padding: 6px; font-size: 12px; font-weight: 600; }
	.phelp { font-size: 11px; color: var(--muted); white-space: pre-line; }
	.pfoot { display: flex; flex-direction: column; align-items: center; gap: 4px; font-size: 11px; background: color-mix(in srgb, var(--surface) 85%, transparent); border-radius: 8px; padding: 4px 10px; text-align: center; white-space: pre-line; }
	.plinks { display: flex; gap: 10px; color: var(--link); }
</style>
