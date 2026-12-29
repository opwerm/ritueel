#!/usr/bin/env node
// Every page of the built site leads to About and to tsarev.id (site/lib/about.mjs).
// usage: site/scripts/check-about.mjs [dist]
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { aboutProblems } from '../lib/about.mjs';

const dist = process.argv[2] ?? 'site/dist';
// The demo is an app with its own check; ritueel/index.html is the page the Go tool reads.
const pages = readdirSync(dist, { recursive: true }).filter((f) => f.endsWith('.html') && !/^(demo|ritueel|pagefind)\//.test(f));
let failed = 0;
for (const f of pages) for (const p of aboutProblems(readFileSync(join(dist, f), 'utf8'))) { failed++; console.error(`check-about: FAIL ${f}: ${p}`); }
if (pages.length < 20) { failed++; console.error(`check-about: FAIL only ${pages.length} pages in ${dist}; build the site first`); }
if (failed) process.exit(1);
console.log(`check-about: ok (${pages.length} pages)`);
