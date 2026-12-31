// Which files of docs/ the site publishes, and where each one lives. Plain Node, no dependency:
// astro.config.mjs, src/content.config.ts, the scripts and the tests all import it.
//
// The list is site/published.txt. The decision records are working material like the reference
// pages: they have no page, and nothing else stands in for one. An unpublished file of docs/ has
// no page either; its address answers with the not-found page, or with a forward of
// site/public/_redirects when it was online before.
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { RELEASE } from './release.mjs';

// Where the repository is and which branch the site's links to it name. The links to a file
// (GITHUB_DOCS), the "Edit page" links (EDIT_BASE, astro.config.mjs and sync-content.mjs) and
// nothing else are built from these two.
export const REPOSITORY = 'https://github.com/opwerm/ritueel';
export const BRANCH = 'main';

export const GITHUB_DOCS = `${REPOSITORY}/blob/${BRANCH}/docs/`;

/** The start of every "Edit page" link: the address of a file there is this plus its path from the repository root. */
export const EDIT_BASE = `${REPOSITORY}/edit/${BRANCH}/`;

// Addresses of the site that are not a file of docs/ and are served as they are: the live status
// page, "Try it" and the Worker's data.
export const OTHER_ADDRESSES = ['/status/', '/try/'];

/**
 * The repository root: the first directory above this file that has docs/decisions. A build may
 * run this code from a bundled chunk, which is still inside the checkout; the working directory
 * is the second place to look.
 */
export function repoRoot() {
  for (const start of [dirname(fileURLToPath(import.meta.url)), process.cwd()]) {
    for (let dir = start; ; dir = dirname(dir)) {
      if (existsSync(join(dir, 'docs', 'decisions'))) return dir;
      if (dirname(dir) === dir) break;
    }
  }
  throw new Error('published.mjs: no docs/decisions above ' + import.meta.url + ' or the working directory');
}

/** Every .md and .mdx file of docs/, as a sorted path relative to docs/ with forward slashes. */
export function docsFiles(root = repoRoot()) {
  const out = [];
  const walk = (dir, prefix) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const rel = prefix + entry.name;
      if (entry.isDirectory()) walk(join(dir, entry.name), rel + '/');
      else if (/\.mdx?$/.test(entry.name)) out.push(rel);
    }
  };
  walk(join(root, 'docs'), '');
  return out.sort();
}

/** A decision record: docs/decisions/NNNN-*.md, without the template (0000). */
export function isRecord(file) {
  return /^decisions\/\d{4}-.+\.md$/.test(file) && !file.startsWith('decisions/0000-');
}

// The guides that a page names and that the site does not publish yet. A link to one of them leads to
// its file at the tag of the newest release, so that the guide fits the program that the reader has.
// The words "on GitHub" stand beside such a link (site/test/menu.test.mjs). When a guide is published,
// take it off this list: the link then leads to its page. TAG follows the version in release.mjs.
export const TAG = `v${RELEASE.version}`;
export const GUIDES_AT_TAG = [
  'guides/main-keys-on-cards.md',
  'guides/company-root-on-two-cards.md',
  'guides/re-sign-yearly.md',
  'guides/lost-root-card.md',
  'guides/prepare-a-root-card.md',
];

/** The address on GitHub of a docs file that the site does not publish. */
export function unpublishedUrl(file) {
  return GUIDES_AT_TAG.includes(file) ? `${REPOSITORY}/blob/${TAG}/docs/${file}` : githubUrl(file);
}

/** The address a docs file has on the site (with the trailing slash the site uses). */
export function addressOf(file) {
  if (file === 'index.mdx' || file === 'index.md') return '/';
  const stem = file.replace(/\.mdx?$/, '').replace(/\/index$/, '');
  return `/${stem}/`;
}

/** The file on GitHub that a docs file is, on `main`. */
export function githubUrl(file) {
  return GITHUB_DOCS + file;
}

/**
 * The lines of site/published.txt, in order. Throws on a duplicate, on a path that is not a file
 * of docs/, on a decision record or the decisions folder, and on a name that starts with `_`:
 * a glob that matches nothing is silent, so a typo would unpublish a page without a word.
 */
export function publishedDocs(root = repoRoot()) {
  const text = readFileSync(join(root, 'site', 'published.txt'), 'utf8');
  const files = new Set(docsFiles(root));
  const list = [];
  const seen = new Set();
  text.split('\n').forEach((raw, i) => {
    const line = raw.trim();
    if (line === '' || line.startsWith('#')) return;
    const at = `site/published.txt:${i + 1}`;
    if (seen.has(line)) throw new Error(`${at}: ${line} is listed twice`);
    seen.add(line);
    if (line.startsWith('decisions/')) {
      throw new Error(`${at}: ${line} is a decision record; the records have no page, and are not listed`);
    }
    if (line.split('/').some((part) => part.startsWith('_'))) {
      throw new Error(`${at}: ${line} starts with an underscore; such files are not pages`);
    }
    if (!files.has(line)) throw new Error(`${at}: ${line} is not a file of docs/`);
    list.push(line);
  });
  return list;
}

/** The keys an entry of site/pages.mjs may have. `title` and `editUrl` are written by the sync from the page itself. */
export const PAGE_KEYS = ['description', 'template', 'hero', 'flow', 'tableOfContents', 'prev', 'next'];

/**
 * The problems of site/pages.mjs against the list: a listed page with no entry, an entry for a path
 * that is not listed, an entry that is not an object, an unknown key, and a missing or empty
 * description. `list` is the result of publishedDocs(), `pages` the exported object of
 * site/pages.mjs. Returns lines of text; none means the file fits the list.
 */
export function pagesProblems(list, pages) {
  const problems = [];
  const has = (path) => Object.hasOwn(pages, path);
  for (const path of list) {
    if (!has(path)) problems.push(`${path}: no entry in site/pages.mjs`);
  }
  for (const path of Object.keys(pages)) {
    if (!list.includes(path)) {
      problems.push(`site/pages.mjs: ${path} is not in site/published.txt`);
      continue;
    }
    const entry = pages[path];
    if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) {
      problems.push(`site/pages.mjs: ${path}: the entry is not an object`);
      continue;
    }
    for (const key of Object.keys(entry)) {
      if (!PAGE_KEYS.includes(key)) problems.push(`site/pages.mjs: ${path}: unknown key "${key}" (the keys are ${PAGE_KEYS.join(', ')})`);
    }
    if (typeof entry.description !== 'string' || entry.description.trim() === '') {
      problems.push(`site/pages.mjs: ${path}: no description`);
    }
  }
  return problems;
}

const cache = new Map();

/** Is this docs file a page of the site: on the list. A decision record never is. */
export function isPublished(file, root = repoRoot()) {
  let set = cache.get(root);
  if (!set) cache.set(root, (set = new Set(publishedDocs(root))));
  return set.has(file);
}

// A file that could be a page of docs/ at all: not a decision record, not the decisions folder,
// and no part of its path starts with an underscore.
const isPageFile = (file) =>
  !isRecord(file) && !file.startsWith('decisions/') && !file.split('/').some((part) => part.startsWith('_'));

/**
 * The files of docs/ that the site does not publish: those that could be a page and are not on
 * the list. Each has no page, no search entry and no sitemap entry, and its old address answers
 * with the not-found page.
 */
export function unpublishedFiles(root = repoRoot()) {
  const published = new Set(publishedDocs(root));
  return docsFiles(root).filter((f) => isPageFile(f) && !published.has(f));
}

/**
 * The docs file behind a site path ("/learn/", "/contributing/tools", "learn/x.md"), looked up
 * under the folder `docs`, or undefined when there is none: the path is not a page of docs/ (the
 * status page, the demo, an asset, a stale address). An explicit .md or .mdx path is looked up
 * as it is written.
 */
export function fileOfPath(path, docs = join(repoRoot(), 'docs')) {
  let start = 0;
  while (start < path.length && path[start] === '/') start++;
  let end = path.length;
  while (end > start && path[end - 1] === '/') end--;
  const rel = path.slice(start, end);
  // A path that climbs out of docs/ (or stands still) is not a page of docs/.
  if (rel.split('/').some((part) => part === '..' || part === '.')) return undefined;
  if (/\.mdx?$/.test(rel)) return existsSync(join(docs, rel)) ? rel : undefined;
  const candidates = rel === '' ? ['index.mdx', 'index.md'] : [`${rel}.md`, `${rel}.mdx`, `${rel}/index.md`, `${rel}/index.mdx`];
  return candidates.find((c) => existsSync(join(docs, c)));
}
