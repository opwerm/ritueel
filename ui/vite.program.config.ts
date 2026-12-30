import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

// The page of the program (src/app/program/): the same screens as "Try it", with the engine that asks ritueel. The build goes
// into the Go package that carries it, internal/window/apppage, and git keeps none of it.
const here = (path: string) => fileURLToPath(new URL(path, import.meta.url));

export default defineConfig({
  root: here('./program'),
  base: '/',
  publicDir: here('./public'),
  plugins: [react(), tailwindcss()],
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
