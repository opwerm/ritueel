// Checks the build of the program's own page (npm run build:program): it holds nothing of "Try it", no made-up card and no
// question form, it names no remote host but the ones listed, its page connects to ritueel only, and each file has a kind that
// the window gives out.
// usage: node scripts/check-program.mjs [folder]
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { extname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const dir = process.argv[2] ? resolve(process.argv[2]) : fileURLToPath(new URL('../../internal/window/apppage/files/app', import.meta.url));
// The namespace of SVG, and the pages that React and MUI name in their messages. The addresses of ritueel and of GitHub stand
// in a page as text without "https", because the program opens them.
const ALLOWED = new Set(['www.w3.org', 'react.dev', 'mui.com']);

let failed = 0;
const expect = (good, what) => {
  if (!good) failed += 1;
  console.log(good ? 'ok  ' : 'FAIL', what);
};

if (!existsSync(dir)) {
  console.error(`FAIL ${dir} is missing, build it first (npm run build:program)`);
  process.exit(1);
}
const all = readdirSync(dir, { recursive: true, withFileTypes: true }).filter((f) => f.isFile());
const files = all.map((f) => join(f.parentPath, f.name));
const code = files.filter((f) => /\.(js|css|html|svg)$/.test(f));
// The comment at the head of the CSS names the page of Tailwind. A browser loads nothing from a comment.
const read = (f) => (f.endsWith('.css') ? readFileSync(f, 'utf8').replace(/\/\*[\s\S]*?\*\//g, '') : readFileSync(f, 'utf8'));
const text = code.map(read).join('\n');
const html = readFileSync(join(dir, 'index.html'), 'utf8');
const policy = Object.fromEntries((html.match(/content="(default-src[^"]*)"/)?.[1] ?? '').split('; ').map((rule) => [rule.split(' ')[0], rule.slice(rule.indexOf(' ') + 1)]));

// The kinds that internal/window/serve.go gives out. A file of another kind would be missing in the window.
const serve = readFileSync(new URL('../../internal/window/serve.go', import.meta.url), 'utf8');
const kinds = new Set([...(serve.match(/^var types = [\s\S]*?^\}/m)?.[0] ?? '').matchAll(/"(\.\w+)":/g)].map((m) => m[1]));
const unknown = all.map((f) => f.name).filter((name) => !kinds.has(extname(name)));
expect(kinds.size > 5 && !unknown.length, `each file has a kind that the window gives out${unknown.length ? `: not ${unknown.join(', ')}` : ''}`);
expect(files.some((f) => f.endsWith('THIRD-PARTY-LICENSES.txt')), 'the licences of the packages are beside it');
expect(!files.some((f) => f.endsWith('.map')), 'no source map is beside it');

const hosts = [...new Set([...text.matchAll(/https?:\/\/([a-z0-9-]+(?:\.[a-z0-9-]+)+)/gi)].map((m) => m[1]))];
const strange = hosts.filter((h) => !ALLOWED.has(h));
expect(!strange.length, `names no remote host but ${[...ALLOWED].join(', ')}${strange.length ? `: found ${strange.join(', ')}` : ''}`);
expect(policy['default-src'] === "'none'" && policy['connect-src'] === "'self'", 'the page connects to the place that it came from only');
expect(policy['script-src'] === "'self'", 'the page allows scripts from its own folder only');
expect(policy['style-src'] === "'self' 'unsafe-inline'", 'the page allows its own styles, and the ones that MUI writes into it');
expect(!/@import|url\((?!['"]?data:)/.test(files.filter((f) => f.endsWith('.css')).map(read).join('\n')), 'the styles load nothing');
expect(!/<script(?![^>]*\bsrc=)[^>]*>/.test(html), 'the page has no inline script');
expect(!/(src|href)="(?!\/)/.test(html), 'the page names its files from the top of its place');

for (const word of ['Try it', '“Try it”', 'made-up', 'Made-up', 'made up', 'plugbtn', 'touchbtn', 'SAFE-1', 'Person Example', 'Show what I type', 'data-1p-ignore']) expect(!text.includes(word), `holds no "${word}"`);
// MUI holds code that would store light or dark. It is switched off (src/app/Look.tsx), and the walk looks that nothing is stored.
for (const call of ['sessionStorage', 'indexedDB', 'document.cookie', 'navigator.usb', 'navigator.credentials', 'navigator.clipboard', 'XMLHttpRequest', 'WebSocket']) expect(!text.includes(call), `uses no ${call}`);
for (const path of ['/view?after=', '/act', '/preview']) expect(text.includes(path), `sends ${path}`);
process.exitCode = failed ? 1 : 0;
