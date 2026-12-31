#!/usr/bin/env node
// The security headers of the built site (public/_headers, copied to the build
// output) against the pages they protect. A static `_headers` file cannot compute
// the hash of an inline script, so this check does: every inline script that a
// page runs must have its sha256 in the script-src of the `/*` rule, and every
// hash in the rule must still be used. A Starlight or Astro upgrade that changes
// an inline script fails here with the line to paste, instead of shipping a page
// whose theme or search script the browser silently refuses to run.
//
//   site/scripts/check-csp.mjs [dist]          check (default dist: site/dist)
//   site/scripts/check-csp.mjs [dist] --print  print the sha256 tokens in use, sorted
//
// Also checked, each failing closed (an empty sweep is a failure):
//   - the headers every response must carry are in the `/*` rule;
//   - the `/*` policy names no external origin except Cloudflare Web Analytics (the CDN
//     injects its beacon at the edge): https://static.cloudflareinsights.com in script-src
//     and https://cloudflareinsights.com in connect-src, exactly, with no wildcard;
//   - no page has an inline event handler or a javascript: URL (the CSP blocks them);
//   - "Try it" (try/index.html) brings a policy of its own that allows no connection and no inline
//     script, and the headers of the site allow all that this policy allows (a browser obeys both);
//   - no line of the file is longer than 2000 characters (Cloudflare drops longer ones).
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { headerRules, headersFor, policyOf } from '../lib/forwards.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const args = process.argv.slice(2);
const print = args.includes('--print');
const dist = resolve(root, args.find((a) => !a.startsWith('--')) ?? 'site/dist');

const problems = [];
const bad = (m) => problems.push(m);

// The inline scripts a browser executes. Data blocks are not governed by script-src.
const DATA_TYPES = /^(application\/(ld\+)?json|importmap|speculationrules|text\/(template|html|plain))$/i;
const inlineScripts = (html) => {
  const out = [];
  for (const m of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script[^>]*>/gi)) {
    if (/\bsrc\s*=/i.test(m[1])) continue;
    const type = /\btype\s*=\s*"([^"]*)"/i.exec(m[1])?.[1];
    if (type && DATA_TYPES.test(type.trim())) continue;
    out.push(m[2]);
  }
  return out;
};
const sha256 = (s) => `'sha256-${createHash('sha256').update(s, 'utf8').digest('base64')}'`;

const pages = [];
const walk = (dir) => {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const f = join(dir, e.name);
    if (e.isDirectory()) walk(f);
    else if (e.name.endsWith('.html')) pages.push(f);
  }
};
walk(dist);
const v2 = pages;
if (v2.length < 10) bad(`only ${v2.length} pages under ${dist}; is this a built site?`);

const used = new Map(); // token -> first page
for (const f of v2) {
  const html = readFileSync(f, 'utf8');
  const rel = relative(dist, f);
  for (const body of inlineScripts(html)) if (!used.has(sha256(body))) used.set(sha256(body), rel);
  if (/<[a-z][^>]*\son[a-z]+\s*=/i.test(html)) bad(`${rel}: an inline event handler; the CSP blocks it. Use addEventListener.`);
  if (/\b(href|src|action)\s*=\s*"\s*javascript:/i.test(html)) bad(`${rel}: a javascript: URL; the CSP blocks it`);
}
if (!used.size) bad('no inline script found in any page; the sweep checked nothing');
if (print) {
  console.log([...used.keys()].sort().join(' '));
  process.exit(0);
}

const file = join(dist, '_headers');
if (!existsSync(file)) {
  console.error(`check-csp: no ${file}; site/public/_headers is missing`);
  process.exit(1);
}
const text = readFileSync(file, 'utf8');
text.split('\n').forEach((l, i) => { if (l.length > 2000) bad(`_headers line ${i + 1} is ${l.length} characters; Cloudflare ignores lines over 2000`); });

// Sections: a path line at column 0, then indented header lines.
const sections = new Map();
let cur = null;
for (const line of text.split('\n')) {
  if (!line.trim() || line.trimStart().startsWith('#')) continue;
  if (!/^\s/.test(line)) { cur = line.trim(); sections.set(cur, []); } else if (cur) sections.get(cur).push(line.trim());
}
const header = (sec, name) => sections.get(sec)?.find((l) => l.toLowerCase().startsWith(name.toLowerCase() + ':'))?.slice(name.length + 1).trim();

const all = sections.get('/*');
if (!all) bad('_headers has no /* rule');
else {
  for (const h of ['Content-Security-Policy', 'X-Content-Type-Options', 'X-Frame-Options', 'Referrer-Policy', 'Permissions-Policy']) {
    if (!header('/*', h)) bad(`the /* rule sets no ${h}`);
  }
  const csp = header('/*', 'Content-Security-Policy') ?? '';
  const dir = (n) => csp.split(';').map((d) => d.trim()).find((d) => d.split(/\s+/)[0] === n);
  for (const [n, want] of [['frame-ancestors', "'none'"], ['object-src', "'none'"], ['base-uri', "'self'"], ['default-src', "'self'"]]) {
    if (!dir(n)?.split(/\s+/).slice(1).includes(want)) bad(`the CSP lacks ${n} ${want}`);
  }
  // External origins: only the two of Cloudflare Web Analytics, each in its own directive.
  const allowedOrigins = { 'script-src': 'https://static.cloudflareinsights.com', 'connect-src': 'https://cloudflareinsights.com' };
  const isLocal = (t) => /^'[a-z0-9-]+'$/i.test(t) || /^'(sha256|sha384|sha512)-[A-Za-z0-9+/=_-]+'$/.test(t) || /^(data|blob):$/.test(t);
  for (const d of csp.split(';').map((x) => x.trim()).filter(Boolean)) {
    const [name, ...tokens] = d.split(/\s+/);
    for (const t of tokens) {
      if (isLocal(t)) continue;
      if (allowedOrigins[name] !== t) bad(`the CSP directive ${name} allows ${t}; the only external origins are ${Object.entries(allowedOrigins).map(([k, v]) => `${v} in ${k}`).join(' and ')}`);
    }
  }
  for (const [name, origin] of Object.entries(allowedOrigins)) {
    if (!dir(name)?.split(/\s+/).includes(origin)) bad(`the CSP directive ${name} lacks ${origin} (Cloudflare Web Analytics)`);
  }
  const script = dir('script-src') ?? '';
  if (/'unsafe-inline'|'unsafe-eval'|\*/.test(script)) bad(`the script-src allows unsafe-inline, unsafe-eval or a wildcard: ${script.slice(0, 80)}`);
  const listed = new Set(script.split(/\s+/).filter((t) => t.startsWith("'sha256-")));
  for (const [t, page] of used) if (!listed.has(t)) bad(`script-src lacks ${t} (inline script on ${page})`);
  for (const t of listed) if (!used.has(t)) bad(`script-src lists ${t}, which no page uses any more; remove it`);
}

// "Try it" has its own policy in a <meta>. The browser applies it and the header, so a source works only
// when both name it: the page's policy must be the strict one, and the header must not take away from it.
const tryPage = join(dist, 'try', 'index.html');
if (!existsSync(tryPage)) bad('try/index.html is missing: "Try it" is not in the build');
else {
  const html = readFileSync(tryPage, 'utf8');
  const own = policyOf(/<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]*)"/.exec(html)?.[1] ?? '');
  for (const [name, want] of [['default-src', "'none'"], ['connect-src', "'none'"], ['object-src', "'none'"], ['base-uri', "'none'"], ['form-action', "'none'"], ['script-src', "'self'"]]) {
    if (own.get(name)?.join(' ') !== want) bad(`try/index.html: its own policy must say ${name} ${want}, and says "${own.get(name)?.join(' ') ?? 'nothing'}"`);
  }
  if (inlineScripts(html).length) bad('try/index.html has an inline script; its own policy blocks it');
  const served = policyOf(headersFor(headerRules(text), '/try/')['Content-Security-Policy'] ?? '');
  for (const [name, sources] of own) {
    const allowed = served.get(name) ?? served.get('default-src') ?? [];
    for (const s of sources) if (s !== "'none'" && !allowed.includes(s)) bad(`"Try it" needs ${name} ${s}, and the headers of the site do not allow it`);
  }
}
if (problems.length) {
  for (const p of problems) console.error(`check-csp: ${p}`);
  console.error(`check-csp: the sha256 tokens in use, to paste into script-src of the /* rule in site/public/_headers:\n${[...used.keys()].sort().join(' ')}`);
  process.exit(1);
}
console.log(`check-csp: ok (${v2.length} pages, ${used.size} inline-script hashes)`);
