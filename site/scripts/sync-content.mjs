#!/usr/bin/env node
// Copies the published pages of docs/ into site/src/content/docs, the folder the site's content
// collection reads, before every build. The list is site/published.txt. The folder is generated
// and ignored by Git; docs/ stays the only place a page is written.
//
// A page of docs/ is plain Markdown: no front matter, and its first line is `# Title`. A copy is
// the same file at the same relative path, made from the page and from its entry in
// site/pages.mjs:
//   - the front matter, written first: `title` (the text of the H1), `description` and the other
//     settings of the entry, and `editUrl`, the address of the file on GitHub. Every value is
//     written with JSON.stringify (JSON is YAML), one key per line, so that no quoting rule of YAML
//     can change a title or the HTML of the start page;
//   - then a blank line, and the text of the page without its H1 line: Starlight shows the title
//     from the front matter, so the heading is not repeated;
//   - every link to another file is resolved (site/lib/links.mjs). A page links a file by a path
//     relative to itself (`../learn/what-is-a-root.mdx`, `glossary.md#root`), so the link also works
//     on GitHub; the copy gets the address the site needs: the page's address when the file is
//     published, else the file or the folder on GitHub. A link written as a site path (`/learn/`)
//     is kept, and goes to GitHub only when no page is behind it. Code fences, inline code and
//     addresses of other hosts are left alone. A link to nothing, a reference-style definition, a
//     target in angle brackets, a picture of this site and a relative address in HTML cannot be
//     resolved: each fails the sync as `docs/<file>: <what was found>`;
//   - a block between `<!-- include: file.md -->` and `<!-- /include -->` becomes the text of that
//     file (site/lib/include.mjs);
//   - an .mdx page also has its `import` lines changed. A page of docs/ names a site component by
//     a path from docs/ (../../site/src/components/Figure.astro) and Starlight's components by a
//     path into site/node_modules; from the copy those paths lead nowhere, so the first becomes
//     the path from the copy and the second becomes the package name. A relative import of any
//     other shape fails the sync, naming the file and the line. In an .mdx page the H1 comes
//     first, and the imports follow it.
// The rest of the text is never touched; of a link only its target changes.
//
// A page that starts with front matter, a page whose first line is not an H1, a page with a link
// that cannot be resolved, a page with no entry, an entry for a path that is not in
// site/published.txt and an entry with an unknown key all fail the sync, and every such problem is
// reported together.
//
// The folder is emptied first, so a page that leaves the list leaves the folder. The removal is
// guarded: it only ever touches site/src/content/docs, a link there is unlinked and never
// followed, and nothing is removed or written outside site/src/content/.
//
// Every path comes from the repository root, which is found from this file's own place, never
// from the working directory. A failure goes to stderr with exit status 1, and the old folder is
// left alone when a page cannot be prepared.
//
// usage: site/scripts/sync-content.mjs   (from anywhere; takes no argument)
import { closeSync, constants, fstatSync, lstatSync, mkdirSync, openSync, readFileSync, realpathSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { expandIncludes } from '../lib/include.mjs';
import { rewriteLinks, stepFence } from '../lib/links.mjs';
import { EDIT_BASE, pagesProblems, publishedDocs } from '../lib/published.mjs';
import { pages as PAGES } from '../pages.mjs';

/** What an import of Starlight's components becomes in a copy. */
export const STARLIGHT_COMPONENTS = '@astrojs/starlight/components';

/** The repository root, from the place of this file (site/scripts/), not from the working directory. */
export function defaultRoot() {
  return resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
}

// Is `child` a path strictly below `parent` (both absolute and resolved)?
function inside(parent, child) {
  const rel = relative(parent, child);
  return rel !== '' && rel !== '..' && !rel.startsWith('..' + sep) && !isAbsolute(rel);
}

const toPosix = (p) => p.split(sep).join('/');

/**
 * The text of an .mdx page of docs/ for its copy: the relative `import` lines outside code fences
 * rewritten, every other byte kept. `file` is the page's path relative to docs/, `root` the
 * repository root. Handles two forms: a component of site/src/components (becomes the relative
 * path from the copy's folder) and site/node_modules/@astrojs/starlight/dist/components.ts
 * (becomes "@astrojs/starlight/components"). Throws "<file>:<line>: ..." on any other relative
 * import, on an import that does not fit on one line, and on one it cannot read.
 */
export function rewriteMdxImports(text, file, root) {
  const sourceDir = resolve(root, 'docs', dirname(file));
  const copyDir = resolve(root, 'site', 'src', 'content', 'docs', dirname(file));
  const components = resolve(root, 'site', 'src', 'components');
  const starlight = resolve(root, 'site', 'node_modules', '@astrojs', 'starlight', 'dist', 'components.ts');

  const lines = text.split('\n');
  let i = 0;
  // The front matter is YAML, not code: skip it.
  if (lines[0].trimEnd() === '---') {
    const end = lines.findIndex((line, n) => n > 0 && line.trimEnd() === '---');
    if (end !== -1) i = end + 1;
  }
  let fence = null; // { char, length } while inside a code fence
  for (; i < lines.length; i++) {
    // Work on the bare line; a trailing \r (a CRLF file) is put back when the line is rewritten.
    const cr = lines[i].endsWith('\r') ? '\r' : '';
    const line = cr ? lines[i].slice(0, -1) : lines[i];
    const state = stepFence(fence, line);
    fence = state.fence;
    if (state.inCode) continue;
    if (!/^\s*import(?![\w$])/.test(line)) continue;
    const at = `${file}:${i + 1}`;
    // One quoted path, then at most a semicolon and a comment.
    const m = /^(\s*import\b[^'"]*?)(['"])([^'"]*)\2(\s*;?\s*(?:\/\/.*)?)$/.exec(line);
    if (!m) throw new Error(`${at}: cannot read this import (it must fit on one line, with one quoted path): ${line.trim()}`);
    const spec = m[3];
    if (!spec.startsWith('./') && !spec.startsWith('../')) continue; // a package or an absolute path: as written
    const target = resolve(sourceDir, spec);
    let rewritten;
    if (target === starlight) {
      rewritten = STARLIGHT_COMPONENTS;
    } else if (inside(components, target) && target.endsWith('.astro')) {
      const rel = toPosix(relative(copyDir, target));
      rewritten = rel.startsWith('../') ? rel : `./${rel}`;
    } else {
      throw new Error(`${at}: the import of ${spec} is not a form this script rewrites (a component of site/src/components, or Starlight's components)`);
    }
    lines[i] = `${m[1]}${m[2]}${rewritten}${m[2]}${m[4]}${cr}`;
  }
  return lines.join('\n');
}

// The line at `at` without its end of line, and where the next line starts.
function lineAt(text, at) {
  const nl = text.indexOf('\n', at);
  const end = nl === -1 ? text.length : nl;
  return { line: text.slice(at, end).replace(/\r$/, ''), next: nl === -1 ? text.length : nl + 1 };
}

/**
 * The title and the body of a page of docs/. The page must not start with front matter, and its
 * first line that is not blank must be an H1, `# Title`. Returns `title` (the text of the H1) and
 * `bodyAt`, the offset in `text` where the body starts: after the H1 line and the blank lines that
 * follow it. Throws "<file>: ..." otherwise. `file` is the page's path relative to docs/.
 */
export function parsePage(text, file) {
  if (lineAt(text, 0).line.trimEnd() === '---') {
    throw new Error(`${file}: starts with front matter; a published page is plain Markdown, and its settings are in site/pages.mjs`);
  }
  let at = 0;
  while (at < text.length && lineAt(text, at).line.trim() === '') at = lineAt(text, at).next;
  if (at >= text.length) throw new Error(`${file}: has no text; its first line must be an H1 ("# Title")`);
  const { line, next } = lineAt(text, at);
  const m = /^#[ \t]+(\S(?:.*\S)?)[ \t]*$/.exec(line);
  if (!m) throw new Error(`${file}: the first line of text is not an H1 ("# Title"): ${line.trim()}`);
  at = next;
  while (at < text.length && lineAt(text, at).line.trim() === '') at = lineAt(text, at).next;
  return { title: m[1], bodyAt: at };
}

// A value of the front matter. JSON is YAML, so a string, a number or a boolean is its JSON; an
// object is a flow mapping with a space after each colon, which every YAML reader takes.
function yamlValue(value) {
  if (Array.isArray(value)) return `[${value.map(yamlValue).join(', ')}]`;
  if (value !== null && typeof value === 'object') {
    return `{${Object.entries(value).map(([k, v]) => `${JSON.stringify(k)}: ${yamlValue(v)}`).join(', ')}}`;
  }
  return JSON.stringify(value);
}

/**
 * The front matter of a copy, closing line and its end of line included: `title`, then the keys of
 * the page's entry in site/pages.mjs in their order, then `editUrl`, the address of the page's file
 * on GitHub. `file` is the page's path relative to docs/.
 */
export function frontMatter(file, title, entry) {
  const lines = ['---', `title: ${JSON.stringify(title)}`];
  for (const [key, value] of Object.entries(entry)) lines.push(`${key}: ${yamlValue(value)}`);
  lines.push(`editUrl: ${JSON.stringify(`${EDIT_BASE}docs/${file}`)}`, '---', '');
  return lines.join('\n');
}

// Empties site/src/content/docs under <root>/site/src/content/, or fails. Returns the folder.
function clearTarget(root) {
  const contentDir = join(root, 'site', 'src', 'content');
  const target = join(contentDir, 'docs');
  let st;
  try {
    st = lstatSync(contentDir);
  } catch {
    throw new Error(`${contentDir} is missing`);
  }
  // Check 1: the folder that holds the target is a real folder, reached without a link.
  if (st.isSymbolicLink() || !st.isDirectory()) throw new Error(`${contentDir} is not a plain folder`);
  const realContent = realpathSync(contentDir);
  if (realContent !== join(realpathSync(root), 'site', 'src', 'content')) {
    throw new Error(`${contentDir} is reached through a link; refusing to remove anything`);
  }
  let found;
  try {
    found = lstatSync(target);
  } catch (e) {
    if (e.code === 'ENOENT') return target;
    throw e;
  }
  // Check 2: a link is unlinked, never followed.
  if (found.isSymbolicLink()) {
    unlinkSync(target);
    return target;
  }
  if (!found.isDirectory()) throw new Error(`${target} is neither a folder nor a link`);
  // Check 3: what is removed lies inside site/src/content/.
  if (!inside(realContent, realpathSync(target))) throw new Error(`${target} resolves outside ${contentDir}`);
  rmSync(target, { recursive: true });
  return target;
}

// Reads docs/<file> and returns its bytes, or throws with a message that names the page. The file
// is opened one time. The look (is it a file?) and the read both use that open file, so nothing can
// change between the look and the read. The open does not wait (a named pipe would wait for a
// writer), and an entry that cannot be opened for reading at all (a socket) is not a file.
function readPage(from, file) {
  let fd;
  try {
    fd = openSync(from, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
  } catch (e) {
    if (e.code === 'ENXIO') throw new Error(`${file}: docs/${file} is not a file`);
    throw new Error(`${file}: listed in site/published.txt, but docs/${file} does not exist`);
  }
  try {
    if (!fstatSync(fd).isFile()) throw new Error(`${file}: docs/${file} is not a file`);
    return readFileSync(fd);
  } finally {
    closeSync(fd);
  }
}

/**
 * Makes the copies of the pages of <root>/site/published.txt in memory: reads <root>/docs/, checks
 * every page and every entry, and writes and removes nothing. `root` defaults to the repository
 * root; `pages` defaults to the object of site/pages.mjs (the entry of each page: its description
 * and settings). Returns `{ file, title, data }` for each page, in the order of the list: `file`
 * is the path relative to docs/, `title` the text of the H1, `data` a Buffer with the full bytes of
 * the copy. Throws one Error that names every problem: a page that cannot be prepared (a listed
 * file that is missing, front matter, no H1, a link that cannot be resolved, an import that is not
 * handled) and every fault of the
 * entries (no entry, an entry for a path that is not listed, an unknown key, no description).
 */
export function preparePages({ root = defaultRoot(), pages = PAGES } = {}) {
  root = resolve(root);
  const list = publishedDocs(root);
  const docs = join(root, 'docs');
  // What a link is resolved against: this root, and the list read from it.
  const published = new Set(list);
  const context = { root, docsRoot: docs, isPublished: (f) => published.has(f) };

  const problems = [];
  const outputs = [];
  for (const file of list) {
    try {
      const from = join(docs, file);
      const data = readPage(from, file);
      const text = data.toString('utf8');
      if (!Buffer.from(text, 'utf8').equals(data)) throw new Error(`${file}: not valid UTF-8`);
      const { title, bodyAt } = parsePage(text, file);
      // The entry is checked as a whole below; a page with no usable entry only needs to be skipped here.
      const entry = Object.hasOwn(pages, file) ? pages[file] : null;
      if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) continue;
      // The links of the body are resolved first (site/lib/links.mjs); the text before the body,
      // the H1, is kept, so `bodyAt` holds for the page with its links resolved.
      // `bodyAt` is an offset in the source, so the body starts on the line after the newlines before it.
      const bodyLine = text.slice(0, bodyAt).split('\n').length;
      const body = expandIncludes(text.slice(bodyAt), file, docs);
      const linked = rewriteLinks(body, file, context, { firstLine: bodyLine });
      if (linked.problems.length) {
        problems.push(...linked.problems.map((p) => `docs/${file}: ${p}`));
        continue;
      }
      const resolved = text.slice(0, bodyAt) + linked.text;
      // The import rewrite keeps every line before the first import, so `bodyAt` holds for its result.
      const source = file.endsWith('.mdx') ? rewriteMdxImports(resolved, file, root) : resolved;
      outputs.push({ file, title, data: Buffer.from(`${frontMatter(file, title, entry)}\n${source.slice(bodyAt)}`, 'utf8') });
    } catch (e) {
      problems.push(e.message);
    }
  }
  problems.push(...pagesProblems(list, pages));
  if (problems.length) throw new Error(problems.join('\n'));
  return outputs;
}

/**
 * Copies the pages of <root>/site/published.txt from <root>/docs/ to <root>/site/src/content/docs/,
 * after emptying that folder. The copies are made first by preparePages (same `root` and `pages`
 * options): a page that cannot be prepared throws its Error and nothing has been removed. Returns
 * the copied paths (relative to docs/), in the order of the list. Also throws when the removal
 * guard refuses.
 */
export function syncContent({ root = defaultRoot(), pages = PAGES } = {}) {
  root = resolve(root);
  const outputs = preparePages({ root, pages });

  const target = clearTarget(root);
  mkdirSync(target);
  for (const { file, data } of outputs) {
    const to = resolve(target, file);
    if (!inside(target, to)) throw new Error(`${file}: its copy would lie outside ${target}`);
    mkdirSync(dirname(to), { recursive: true });
    writeFileSync(to, data);
  }
  return outputs.map((o) => o.file);
}

function main() {
  try {
    const pages = syncContent();
    console.log(`sync-content: ${pages.length} pages`);
  } catch (e) {
    for (const line of String(e.message ?? e).split('\n')) console.error(`sync-content: ${line}`);
    process.exit(1);
  }
}

// Run only as a program; importing this file does nothing.
const entry = process.argv[1];
let isMain = false;
try {
  isMain = entry !== undefined && import.meta.url === pathToFileURL(realpathSync(entry)).href;
} catch {
  isMain = false;
}
if (isMain) main();
