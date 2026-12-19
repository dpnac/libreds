<script lang="ts">
	// A code of an authenticator app in six boxes, one digit each (typed,
	// pasted or filled in by the browser); the form is sent once the six
	// digits are there. With recovery, a link switches to a text field for
	// a recovery code.
	let {
		value = $bindable(''),
		recovery = false,
		autofocus = false,
		autosubmit = true,
		disabled = false,
		label = 'Code à 6 chiffres',
		oncomplete
	}: {
		value?: string;
		recovery?: boolean;
		autofocus?: boolean;
		autosubmit?: boolean;
		disabled?: boolean;
		label?: string;
		oncomplete?: (code: string) => void;
	} = $props();

	const size = 6;
	const uid = $props.id();
	let mode = $state<'digits' | 'recovery'>('digits');
	let boxes = $state<HTMLInputElement[]>([]);
	let text = $state<HTMLInputElement | null>(null);
	const digits = $derived(Array.from({ length: size }, (_, i) => (/^\d$/.test(value[i] ?? '') ? value[i] : '')));

	// set puts the digits of s from box i on, and moves to the next box.
	function set(i: number, s: string) {
		const d = s.replace(/\D/g, '');
		const next = [...digits];
		if (d === '') {
			next[i] = '';
		} else {
			for (let k = 0; k < d.length && i + k < size; k++) next[i + k] = d[k];
		}
		value = next.join('');
		const filled = next.findIndex((c) => c === '');
		if (d !== '') boxes[filled === -1 ? size - 1 : Math.max(filled, Math.min(i + d.length, size - 1))]?.focus();
		if (filled === -1 && d !== '') complete();
	}

	function complete() {
		oncomplete?.(value);
		if (autosubmit) boxes[0]?.form?.requestSubmit();
	}

	function onkeydown(i: number, e: KeyboardEvent) {
		if (e.key === 'Backspace' && digits[i] === '' && i > 0) {
			e.preventDefault();
			set(i - 1, '');
			boxes[i - 1]?.focus();
		} else if (e.key === 'ArrowLeft' && i > 0) {
			e.preventDefault();
			boxes[i - 1]?.focus();
		} else if (e.key === 'ArrowRight' && i < size - 1) {
			e.preventDefault();
			boxes[i + 1]?.focus();
		}
	}

	function onpaste(i: number, e: ClipboardEvent) {
		const t = e.clipboardData?.getData('text') ?? '';
		if (mode !== 'digits') return;
		e.preventDefault();
		set(i, t);
	}

	function toggle() {
		mode = mode === 'digits' ? 'recovery' : 'digits';
		value = '';
		queueMicrotask(() => (mode === 'digits' ? boxes[0] : text)?.focus());
	}

	// Focus: at first if asked, and back to the first box once the code
	// is cleared (a refused code).
	let mounted = false;
	$effect(() => {
		const ready = value === '' && !disabled;
		if (!mounted) {
			mounted = true;
			if (autofocus) queueMicrotask(() => boxes[0]?.focus());
			return;
		}
		if (ready && autofocus && mode === 'digits') queueMicrotask(() => boxes[0]?.focus());
	});
</script>

<div class="code-input">
	{#if mode === 'digits'}
		<div class="small lbl" id="{uid}-label">{label}</div>
		<div class="boxes" role="group" aria-labelledby="{uid}-label">
			{#each digits as d, i (i)}
				<input
					bind:this={boxes[i]}
					class="box"
					value={d}
					{disabled}
					inputmode="numeric"
					pattern="[0-9]*"
					autocomplete={i === 0 ? 'one-time-code' : 'off'}
					maxlength={i === 0 ? size : 1}
					aria-label={`Chiffre ${i + 1} sur ${size}`}
					oninput={(e) => {
						// One digit typed, or several pasted or filled in.
						set(i, e.currentTarget.value);
						e.currentTarget.value = digits[i];
					}}
					onkeydown={(e) => onkeydown(i, e)}
					onpaste={(e) => onpaste(i, e)}
					onfocus={(e) => e.currentTarget.select()}
				/>
			{/each}
		</div>
	{:else}
		<label class="field"
			>Code de secours
			<input
				bind:this={text}
				class="inp code"
				bind:value
				{disabled}
				autocomplete="off"
				autocapitalize="off"
				spellcheck="false"
				placeholder="xxxxx-xxxxx"
			/>
		</label>
	{/if}
	{#if recovery}
		<button type="button" class="lnk small" onclick={toggle}>
			{mode === 'digits' ? 'Utiliser un code de secours' : 'Utiliser le code de l’application'}
		</button>
	{/if}
</div>

<style>
	.code-input { display: flex; flex-direction: column; gap: 8px; align-items: flex-start; }
	.lbl { font-weight: 500; }
	.boxes { display: flex; gap: 8px; width: 100%; }
	.box {
		flex: 1 1 0;
		min-width: 0;
		max-width: 52px;
		height: 56px;
		text-align: center;
		font-family: var(--mono);
		font-size: 22px;
		border: 1px solid var(--line);
		border-radius: 10px;
		background: #f9fafb;
		color: inherit;
		padding: 0;
	}
	.box:focus { outline: none; border-color: var(--accent); box-shadow: 0 0 0 3px var(--accent-bg); background: #fff; }
	.box:disabled { opacity: .6; }
	.code-input :global(.field) { width: 100%; }
</style>
