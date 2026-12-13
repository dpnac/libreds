<script lang="ts">
	import { passwordRules } from '#lib/i18n.ts';
	import { passwordProblems } from '#lib/password.ts';

	// When confirm is given, a last line checks that both entries match.
	let { password, username = '', confirm }: { password: string; username?: string; confirm?: string } = $props();
	const problems = $derived(passwordProblems(password, username));
</script>

<ul class="checks" aria-label="Règles du mot de passe">
	{#each passwordRules as r (r.key)}
		{@const ok = password.length > 0 && !problems.includes(r.key)}
		<li class:ok>{ok ? '✓' : '○'} {r.label}</li>
	{/each}
	{#if confirm !== undefined}
		{@const ok = password.length > 0 && password === confirm}
		<li class:ok>{ok ? '✓' : '○'} Confirmation identique</li>
	{/if}
</ul>

<style>
	.checks { list-style: none; margin: 0; padding: 0; display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 4px 12px; font-size: 13px; color: var(--muted); }
	.ok { color: var(--ok); font-weight: 600; }
</style>
