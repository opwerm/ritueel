// The published pages of this repository, read as they are (nothing is written): each one is plain
// Markdown, has an entry in site/pages.mjs, and gives the copy the site builds from it.
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { EDIT_BASE, PAGE_KEYS, publishedDocs, repoRoot } from '../lib/published.mjs';
import { pages } from '../pages.mjs';
import { frontMatter, preparePages } from '../scripts/sync-content.mjs';

const root = repoRoot();
const list = publishedDocs(root);

let prepared;
const results = () => (prepared ??= preparePages());

const source = (file) => readFileSync(join(root, 'docs', file), 'utf8');

// The five pages that stand alone, one for each case.
const CASE_PAGES = ['pki.md', 'sign-releases.md', 'commits.md', 'ssh.md', 'logins.md'];

// The lines between the two lines of three dashes at the start of a copy.
const frontLines = (data) => {
  const lines = data.toString('utf8').split('\n');
  assert.equal(lines[0], '---');
  return lines.slice(1, lines.indexOf('---', 1));
};

test('every published page is prepared, one result for each, in the order of the list', () => {
  const out = results();
  assert.ok(list.length > 0);
  assert.equal(out.length, list.length);
  assert.deepEqual(out.map((o) => o.file), list);
});

test('the first line of every source is "# " and the title that is returned', () => {
  for (const { file, title } of results()) {
    const first = source(file).split(/\r?\n/)[0];
    assert.equal(first.trimEnd(), `# ${title}`, file);
  }
});

test('no published source starts with front matter', () => {
  for (const file of list) assert.ok(!source(file).startsWith('---'), `docs/${file}: starts with front matter`);
});

test('the data of a copy is its front matter, a blank line, and a body that does not start with a blank line', () => {
  for (const { file, title, data } of results()) {
    const fm = frontMatter(file, title, pages[file]);
    const text = data.toString('utf8');
    assert.ok(text.startsWith(`${fm}\n`), `${file}: the front matter is not what frontMatter gives`);
    const body = text.slice(fm.length + 1);
    assert.ok(body.trim() !== '', `${file}: the body is empty`);
    assert.ok(!/^[ \t]*\r?\n/.test(body), `${file}: the body starts with a blank line`);
    assert.ok(!body.startsWith(`# ${title}`), `${file}: the title is repeated in the body`);
  }
});

test('every line of a front matter is a key and a JSON value, with a key the site knows', () => {
  const known = new Set(['title', 'editUrl', ...PAGE_KEYS]);
  for (const { file, data } of results()) {
    for (const line of frontLines(data)) {
      const m = /^([A-Za-z]+): (.+)$/.exec(line);
      assert.ok(m, `${file}: not a key and a value: ${line}`);
      assert.ok(known.has(m[1]), `${file}: unknown key ${m[1]}`);
      assert.doesNotThrow(() => JSON.parse(m[2]), `${file}: the value of ${m[1]} is not JSON`);
    }
  }
});

test('the editUrl of every copy names a file that exists in the checkout', () => {
  for (const { file, data } of results()) {
    const line = frontLines(data).find((l) => l.startsWith('editUrl: '));
    assert.ok(line, `${file}: no editUrl`);
    const url = JSON.parse(line.slice('editUrl: '.length));
    assert.equal(url, `${EDIT_BASE}docs/${file}`);
    assert.ok(url.startsWith(EDIT_BASE));
    assert.ok(existsSync(join(root, url.slice(EDIT_BASE.length))), `${file}: ${url} is not a file of the checkout`);
  }
});

test('site/pages.mjs has an entry for each published page and for no other path', () => {
  assert.deepEqual(Object.keys(pages).sort(), [...list].sort());
});

test('every key of every entry is a key the site knows, and no entry has the title or the edit address', () => {
  for (const [file, entry] of Object.entries(pages)) {
    assert.equal(typeof entry, 'object', file);
    for (const key of Object.keys(entry)) assert.ok(PAGE_KEYS.includes(key), `${file}: unknown key ${key}`);
    assert.ok(!('title' in entry) && !('editUrl' in entry) && !('slug' in entry) && !('sidebar' in entry), file);
  }
});

test('every description is one line of 40 to 160 characters', () => {
  for (const file of list) {
    const d = pages[file].description;
    assert.equal(typeof d, 'string', `${file}: no description`);
    assert.ok(!/[\r\n]/.test(d), `${file}: the description has a line break`);
    assert.ok(d.length >= 40 && d.length <= 160, `${file}: the description is ${d.length} characters`);
    assert.equal(d, d.trim(), `${file}: the description has spaces at its ends`);
  }
});

test('the five case pages are splash pages with the landing flow, and no other page has that flow', () => {
  for (const file of CASE_PAGES) {
    assert.ok(list.includes(file), `${file} is not published`);
    assert.equal(pages[file].template, 'splash', `${file}: template`);
    assert.equal(pages[file].flow, 'landing', `${file}: flow`);
  }
  const landing = list.filter((f) => pages[f].flow === 'landing');
  assert.deepEqual([...landing].sort(), [...CASE_PAGES].sort());
});

// Pages link a file by a path relative to it; only this page keeps site paths on purpose.
const SITE_PATHS_KEPT = 'reference/hand-off-contract.md';

test('no published page links a site path, except / and the status page and the demo, and the one page that keeps them', () => {
  for (const file of list) {
    if (file === SITE_PATHS_KEPT) continue;
    let fence = null;
    source(file)
      .split(/\r?\n/)
      .forEach((line, i) => {
        const mark = /^\s*(`{3,}|~{3,})/.exec(line);
        if (fence) {
          if (mark && mark[1][0] === fence[0] && mark[1].length >= fence.length) fence = null;
          return;
        }
        if (mark) {
          fence = mark[1];
          return;
        }
        for (const m of line.replace(/`+[^`]*`+/g, '').matchAll(/\]\(\s*<?([^)\s>]*)/g)) {
          const target = m[1];
          if (!target.startsWith('/')) continue;
          const allowed = target === '/' || target.startsWith('/status/') || target.startsWith('/demo/');
          assert.ok(allowed, `docs/${file}: line ${i + 1}: ${target} is a site path; link the file by its relative path`);
        }
      });
  }
});

test('the start page has a hero whose title is the name mark, and the copy writes it as JSON', () => {
  const hero = pages['index.mdx'].hero;
  assert.ok(hero && typeof hero === 'object', 'index.mdx has no hero');
  assert.equal(typeof hero.title, 'string');
  assert.ok(hero.title.trim() !== '');
  assert.ok(hero.title.includes('class="mark"'), 'the title of the start page is not the name mark');
  const out = results().find((o) => o.file === 'index.mdx');
  const line = frontLines(out.data).find((l) => l.startsWith('hero: '));
  assert.ok(line, 'the copy has no hero line');
  assert.deepEqual(JSON.parse(line.slice('hero: '.length)), hero);
});
