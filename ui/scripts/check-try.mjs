// Checks the build of "Try it" (npm run build:try, in dist-try): it names no remote host but the ones listed, its page
// allows no connection, it holds nothing of the old demo and no transport, and it stores one key: light or dark.
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const dir = fileURLToPath(new URL('../dist-try', import.meta.url));
// The namespace of SVG, the pages that React names in its messages, and the site that a person can go to.
const ALLOWED = new Set(['www.w3.org', 'react.dev', 'ritueel.id']);

let failed = 0;
const expect = (good, what) => {
  if (!good) failed += 1;
  console.log(good ? 'ok  ' : 'FAIL', what);
};

if (!existsSync(dir)) {
  console.error('FAIL dist-try is missing, build it first (npm run build:try)');
  process.exit(1);
}
const files = readdirSync(dir, { recursive: true, withFileTypes: true })
  .filter((f) => f.isFile() && /\.(js|css|html|json|svg)$/.test(f.name))
  .map((f) => join(f.parentPath, f.name));
const text = files.map((f) => readFileSync(f, 'utf8')).join('\n');
const html = readFileSync(join(dir, 'index.html'), 'utf8');

const hosts = [...new Set([...text.matchAll(/https?:\/\/([a-z0-9-]+(?:\.[a-z0-9-]+)+)/gi)].map((m) => m[1]))];
const strange = hosts.filter((h) => !ALLOWED.has(h));
expect(!strange.length, `names no remote host but ${[...ALLOWED].join(', ')}${strange.length ? `: found ${strange.join(', ')}` : ''}`);
expect(html.includes("connect-src 'none'") && html.includes("style-src 'self'") && !html.includes('unsafe-inline'), 'the page allows no connection and no inline style');
expect(!/<script(?![^>]*\bsrc=)[^>]*>/.test(html), 'the page has no inline script');
for (const word of ['Example Release Root A', 'acme-keyring', 'Page state', 'createConnectTransport', 'createRouterTransport', 'MuiButton']) expect(!text.includes(word), `holds no "${word}"`);
for (const call of ['sessionStorage', 'indexedDB', 'document.cookie', 'navigator.usb', 'navigator.credentials']) expect(!text.includes(call), `uses no ${call}`);
const keys = [...text.matchAll(/localStorage\.\w+\(\s*([^,)]+)/g)].map((m) => m[1]);
expect(keys.length > 0 && text.includes('ritueel-mode'), `stores the choice of light or dark (${keys.length} calls)`);
expect(text.includes('Made-up cards'), 'says that the cards are made up');
process.exitCode = failed ? 1 : 0;
