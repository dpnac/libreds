import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import { defineConfig } from 'vite';

export default defineConfig({
	plugins: [
		sveltekit({
			// Single-page app embedded in the Go binary, which serves
			// index.html for every unknown path (nothing is prerendered).
			adapter: adapter({ pages: 'build', assets: 'build', fallback: 'index.html', strict: true })
		})
	],
	server: {
		// `npm run dev` talks to a local `libreds serve`.
		proxy: { '/api': 'http://127.0.0.1:8080' }
	}
});
