<script lang="ts">
	import QRCode from 'qrcode';

	let { value, size = 196 }: { value: string; size?: number } = $props();
	let svg = $state('');

	$effect(() => {
		QRCode.toString(value, { type: 'svg', margin: 1, errorCorrectionLevel: 'M' }).then((s) => (svg = s));
	});
</script>

<div class="qr" style:width="{size}px" style:height="{size}px" role="img" aria-label="QR code de configuration TOTP">
	<!-- Generated locally from the otpauth URI: the secret never leaves the browser. -->
	{@html svg}
</div>

<style>
	.qr { border: 1px solid var(--border); border-radius: 12px; padding: 8px; background: #fff; }
	.qr :global(svg) { width: 100%; height: 100%; display: block; }
</style>
