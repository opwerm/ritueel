#!/usr/bin/env node
// Every forward of the built site (_redirects, from site/public/_redirects) leads to a page that
// exists, and none hides a page (site/lib/forwards.mjs). Run by site/scripts/check-built.sh.
// usage: site/scripts/check-forwards.mjs [dist]
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { forwardProblems, forwards } from '../lib/forwards.mjs';

const dist = process.argv[2] ?? 'site/dist';
const file = join(dist, '_redirects');
if (!existsSync(file)) {
  console.error(`check-forwards: no ${file}; site/public/_redirects is missing`);
  process.exit(1);
}
const text = readFileSync(file, 'utf8');
const problems = forwardProblems(text, dist);
for (const p of problems) console.error(`check-forwards: ${p}`);
if (problems.length) process.exit(1);
console.log(`check-forwards: ok (${forwards(text).length} forwards)`);
