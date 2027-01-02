import { fileURLToPath } from 'node:url';
import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

// "Try it": the app of ritueel with made-up cards (src/app/try/). It stands beside the demo of vite.config.ts, with an entry,
// an output folder and a policy of its own. No network: the policy of the page allows no connection at all.
const here = (path: string) => fileURLToPath(new URL(path, import.meta.url));

// The development server puts its styles and its client into the page. The built page keeps the strict policy.
const relaxed: Plugin = {
  name: 'try-development-policy',
  apply: 'serve',
  transformIndexHtml: (html) => html.replace(/<meta\s+http-equiv="Content-Security-Policy"[^>]*>/, ''),
};

export default defineConfig({
  root: here('./try'),
  base: process.env.BASE ?? '/try/',
  publicDir: here('./public'),
  plugins: [react(), tailwindcss(), relaxed],
  define: {
    // Where the links to the guides and the help go. A person follows them; the page fetches nothing.
    __SITE_URL__: JSON.stringify(process.env.SITE_URL ?? 'https://ritueel.id/'),
    // The Publish page links to the settings of GitHub, where a person adds a key by hand.
    __GITHUB_URL__: JSON.stringify('https://github.com/'),
    // The page of a new card links to the maker's shop with the covers.
    __SHOP_URL__: JSON.stringify('https://www.yubico.com/'),
  },
  server: { fs: { allow: [here('.')] } },
  build: {
    target: 'es2022',
    sourcemap: false,
    outDir: process.env.OUT_DIR ?? here('./dist-try'),
    emptyOutDir: true,
    // Every small file stays a file: the policy allows no data: address.
    assetsInlineLimit: 0,
    license: { fileName: 'THIRD-PARTY-LICENSES.md' },
  },
});
