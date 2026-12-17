#!/usr/bin/env node
// Description lint: every published page (site/published.txt) must have an entry in site/pages.mjs
// with a `description` of 40 to 160 characters on one line (search results, link previews and
// llms.txt are built from it). An entry for a path that is not published, and an entry with a key
// the site does not know, fail too. The files of docs/ that are not published and the ADRs in
// docs/decisions/ have no entry and are not linted here.
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { pagesProblems, publishedDocs } from '../lib/published.mjs';
import { pages } from '../pages.mjs';

const MIN = 40;
const MAX = 160;
const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');

const list = publishedDocs(root);
const problems = pagesProblems(list, pages);
for (const path of list) {
  const entry = pages[path];
  if (!Object.hasOwn(pages, path) || typeof entry?.description !== 'string' || entry.description.trim() === '') continue; // reported above
  const d = entry.description;
  if (/[\r\n]/.test(d)) problems.push(`site/pages.mjs: ${path}: write the description on one line`);
  else if (d.length < MIN || d.length > MAX) {
    problems.push(`site/pages.mjs: ${path}: description is ${d.length} characters, want ${MIN} to ${MAX}`);
  }
}

const checked = list.length;
if (checked === 0) {
  console.error('check-descriptions: no pages in site/published.txt; an empty sweep proves nothing');
  process.exit(1);
}
if (problems.length > 0) {
  for (const p of problems) console.error(p);
  console.error(`check-descriptions: ${problems.length} problems in ${checked} pages`);
  process.exit(1);
}
console.log(`check-descriptions: ${checked} pages, all descriptions ${MIN} to ${MAX} characters`);
