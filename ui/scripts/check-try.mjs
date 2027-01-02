// Checks the build of "Try it" (npm run build:try, in dist-try): it names no remote host but the ones listed, its page
// allows no connection and no script of another place, it holds nothing of the old demo and no transport, and it stores one
// key: light or dark.
// usage: node scripts/check-try.mjs [folder]   (the build for the site stands in site/public/try)
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const dir = process.argv[2] ? resolve(process.argv[2]) : fileURLToPath(new URL('../dist-try', import.meta.url));
// The namespace of SVG, the pages that React and MUI name in their messages, and the two sites that a person can go to: the
// one of ritueel, and GitHub, to add a key by hand.
const ALLOWED = new Set(['www.w3.org', 'react.dev', 'mui.com', 'ritueel.id', 'github.com', 'www.yubico.com']);

let failed = 0;
const expect = (good, what) => {
  if (!good) failed += 1;
  console.log(good ? 'ok  ' : 'FAIL', what);
};

if (!existsSync(dir)) {
  console.error(`FAIL ${dir} is missing, build it first (npm run build:try)`);
  process.exit(1);
}
const files = readdirSync(dir, { recursive: true, withFileTypes: true })
  .filter((f) => f.isFile() && /\.(js|css|html|json|svg)$/.test(f.name))
  .map((f) => join(f.parentPath, f.name));
// The comment at the head of the CSS names the page of Tailwind. A browser loads nothing from a comment.
const read = (f) => (f.endsWith('.css') ? readFileSync(f, 'utf8').replace(/\/\*[\s\S]*?\*\//g, '') : readFileSync(f, 'utf8'));
const text = files.map(read).join('\n');
const html = readFileSync(join(dir, 'index.html'), 'utf8');
const policy = Object.fromEntries((html.match(/content="(default-src[^"]*)"/)?.[1] ?? '').split('; ').map((rule) => [rule.split(' ')[0], rule.slice(rule.indexOf(' ') + 1)]));

const hosts = [...new Set([...text.matchAll(/https?:\/\/([a-z0-9-]+(?:\.[a-z0-9-]+)+)/gi)].map((m) => m[1]))];
const strange = hosts.filter((h) => !ALLOWED.has(h));
expect(!strange.length, `names no remote host but ${[...ALLOWED].join(', ')}${strange.length ? `: found ${strange.join(', ')}` : ''}`);
expect(policy['default-src'] === "'none'" && policy['connect-src'] === "'none'", 'the page allows no connection');
expect(policy['script-src'] === "'self'", 'the page allows scripts from its own folder only');
expect(policy['style-src'] === "'self' 'unsafe-inline'", 'the page allows its own styles, and the ones that MUI writes into it');
expect(!/@import|url\((?!['"]?data:)/.test(files.filter((f) => f.endsWith('.css')).map(read).join('\n')), 'the styles load nothing');
expect(!/<script(?![^>]*\bsrc=)[^>]*>/.test(html), 'the page has no inline script');
for (const word of ['Example Release Root A', 'acme-keyring', 'Page state', 'createConnectTransport', 'createRouterTransport']) expect(!text.includes(word), `holds no "${word}"`);
for (const call of ['sessionStorage', 'indexedDB', 'document.cookie', 'navigator.usb', 'navigator.credentials']) expect(!text.includes(call), `uses no ${call}`);
const keys = [...text.matchAll(/localStorage\.\w+\(\s*([^,)]+)/g)].map((m) => m[1]);
expect(keys.length > 0 && text.includes('ritueel-mode'), `stores the choice of light or dark (${keys.length} calls)`);
expect(text.includes('Made-up cards'), 'says that the cards are made up');
process.exitCode = failed ? 1 : 0;
