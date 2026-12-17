#!/usr/bin/env node
// Writing check: how long are the sentences of the published pages (site/published.txt)? The rule
// is a sentence of about 20 words and never more than 25. The script prints every sentence over 25
// words with its line, then one line of numbers for each page, then the total.
//
// It reports and does not fail, unless you pass --strict: then a page with a long sentence makes
// the exit code 1. Give file names (relative to the repository root) to check those files instead
// of the published pages. It reads the running text only: front matter, code, headings, tables,
// MDX imports, tags on a line of their own, link definitions and a "Sources" section are left out.
// It does not judge words, tone or grammar.
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { publishedDocs } from '../lib/published.mjs';
import { LIMIT, TARGET, measure } from '../lib/writing.mjs';

// A page whose text is a published contract and does not change. It is measured and printed, but
// its long sentences are not listed and do not count in the totals or for --strict.
const EXEMPT = ['reference/hand-off-contract.md'];

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');

const args = process.argv.slice(2);
let strict = false;
const files = [];
for (const arg of args) {
  if (arg === '--strict') strict = true;
  else if (arg.startsWith('--')) {
    console.error(`check-writing: unknown option ${arg} (the only option is --strict)`);
    process.exit(2);
  } else files.push(arg);
}

let names;
if (files.length > 0) {
  names = files.map((f) => relative(root, resolve(root, f)).split(sep).join('/'));
  for (const [i, name] of names.entries()) {
    if (!existsSync(join(root, name))) {
      console.error(`check-writing: ${files[i]}: no such file`);
      process.exit(2);
    }
  }
} else {
  names = publishedDocs(root).map((path) => `docs/${path}`);
}
if (names.length === 0) {
  console.error('check-writing: no pages in site/published.txt; an empty sweep proves nothing');
  process.exit(1);
}

const isExempt = (name) => EXEMPT.some((path) => name === `docs/${path}`);
const preview = (text) => {
  const words = text.split(/\s+/);
  return words.slice(0, 8).join(' ') + (words.length > 8 ? ' …' : '');
};

const results = names.map((name) => ({ name, exempt: isExempt(name), ...measure(readFileSync(join(root, name), 'utf8')) }));

for (const r of results) {
  if (r.exempt) continue;
  for (const s of r.long) console.log(`${r.name}:${s.line}: ${s.words} words: ${preview(s.text)}`);
}
for (const r of results) {
  const suffix = r.exempt ? ' (exempt)' : '';
  console.log(`${r.name}: ${r.sentences} sentences, ${r.words} words, ${r.long.length} over ${LIMIT}, ${r.near} of ${TARGET + 1} to ${LIMIT}${suffix}`);
}

const counted = results.filter((r) => !r.exempt);
const exempt = results.length - counted.length;
const sum = (key) => counted.reduce((total, r) => total + (typeof r[key] === 'number' ? r[key] : r[key].length), 0);
console.log(
  `check-writing: ${counted.length} pages, ${sum('sentences')} sentences, ${sum('long')} over ${LIMIT} words, ${sum('near')} of ${TARGET + 1} to ${LIMIT}` +
    (exempt > 0 ? `, ${exempt} page${exempt === 1 ? '' : 's'} exempt` : ''),
);
if (strict && sum('long') > 0) process.exit(1);
