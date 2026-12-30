import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

// The page of the program (src/app/program/): the same screens as "Try it", with the engine that asks ritueel. The build goes
// into the Go package that carries it, internal/window/apppage, and git keeps none of it.
const here = (path: string) => fileURLToPath(new URL(path, import.meta.url));

// Writes program-modules.json: the files of npm packages whose code is in the built page. tools/licenses reads it and puts the
// licences of those packages into THIRD_PARTY_LICENSES. An entry is a path from this folder.
const bundled: Plugin = {
  name: 'bundled-modules',
  generateBundle(_, bundle) {
    const found = new Set<string>();
    const add = (name: string) => found.add(`node_modules/${name}/package.json`);
    // Tailwind puts the CSS of a package into our style file, and the build keeps no id for it: the imports are read.
    const styles = (file: string) => {
      for (const [, name = ''] of readFileSync(file, 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').matchAll(/@(?:import|plugin)\s+['"]([^'"]+)['"]/g)) {
        if (name.startsWith('.')) styles(resolve(dirname(file), name));
        else add(name.split('/').slice(0, name.startsWith('@') ? 2 : 1).join('/'));
      }
    };
    for (const chunk of Object.values(bundle)) {
      if (chunk.type !== 'chunk') continue;
      for (const [id, module] of Object.entries(chunk.modules)) {
        const file = id.replace(/\?.*$/, '');
        // The helpers that the bundler itself writes into the page.
        const helper = /^\0(rolldown|vite)\//.exec(file)?.[1];
        if (helper) add(helper);
        else if (file.startsWith('\0')) this.error(`no package is known for the module ${JSON.stringify(id)}`);
        else if (file.endsWith('.css')) styles(file);
        else if (!module.renderedLength) continue;
        if (!file.startsWith('\0') && file.includes('/node_modules/')) found.add(relative(here('.'), file));
      }
    }
    writeFileSync(here('./program-modules.json'), `${JSON.stringify([...found].sort(), null, 2)}\n`);
  },
};

export default defineConfig({
  root: here('./program'),
  base: '/',
  publicDir: here('./public'),
  plugins: [react(), tailwindcss(), bundled],
  build: {
    target: 'es2022',
    sourcemap: false,
    outDir: process.env.OUT_DIR ?? here('../internal/window/apppage/files/app'),
    emptyOutDir: true,
    // Every small file stays a file: the policy allows no data: address.
    assetsInlineLimit: 0,
    // The script that loads a module ahead of time asks the network by itself. This page has one script and needs none of it.
    modulePreload: { polyfill: false },
    // The window gives out no file that ends in .md.
    license: { fileName: 'THIRD-PARTY-LICENSES.txt' },
  },
});
