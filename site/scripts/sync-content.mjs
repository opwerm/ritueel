#!/usr/bin/env node
// Copies the published pages of docs/ into site/src/content/docs, the folder the site's content
// collection reads, before every build. The list is site/published.txt. The folder is generated
// and ignored by Git; docs/ stays the only place a page is written.
//
// A copy is the same file at the same relative path:
//   - a .md page is copied byte for byte;
//   - an .mdx page is copied with its `import` lines changed and nothing else. A page of docs/
//     names a site component by a path from docs/ (../../site/src/components/Figure.astro) and
//     Starlight's components by a path into site/node_modules; from the copy those paths lead
//     nowhere, so the first becomes the path from the copy and the second becomes the package
//     name. A relative import of any other shape fails the sync, naming the file and the line.
//   Front matter and text are never touched.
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
import { publishedDocs } from '../lib/published.mjs';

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
    const mark =/^\s*(`{3,}|~{3,})(.*)$/.exec(line);
    if (fence) {
      if (mark && mark[1][0] === fence.char && mark[1].length >= fence.length && mark[2].trim() === '') fence = null;
      continue;
    }
    // A backtick fence has no backtick in its info string; otherwise it is inline code.
    if (mark && !(mark[1][0] === '`' && mark[2].includes('`'))) {
      fence = { char: mark[1][0], length: mark[1].length };
      continue;
    }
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
 * Copies the pages of <root>/site/published.txt from <root>/docs/ to <root>/site/src/content/docs/,
 * after emptying that folder. `root` defaults to the repository root. Returns the copied paths
 * (relative to docs/), in the order of the list. Throws one Error that names every page that
 * cannot be prepared (a listed file that is missing, an import that is not handled); then nothing
 * has been removed. Also throws when the removal guard refuses.
 */
export function syncContent({ root = defaultRoot() } = {}) {
  root = resolve(root);
  const list = publishedDocs(root);
  const docs = join(root, 'docs');

  // Prepare every copy in memory first: a page that fails leaves the old folder as it was.
  const problems = [];
  const outputs = [];
  for (const file of list) {
    try {
      const from = join(docs, file);
      let data = readPage(from, file);
      if (file.endsWith('.mdx')) {
        const text = data.toString('utf8');
        if (!Buffer.from(text, 'utf8').equals(data)) throw new Error(`${file}: not valid UTF-8`);
        data = Buffer.from(rewriteMdxImports(text, file, root), 'utf8');
      }
      outputs.push([file, data]);
    } catch (e) {
      problems.push(e.message);
    }
  }
  if (problems.length) throw new Error(problems.join('\n'));

  const target = clearTarget(root);
  mkdirSync(target);
  for (const [file, data] of outputs) {
    const to = resolve(target, file);
    if (!inside(target, to)) throw new Error(`${file}: its copy would lie outside ${target}`);
    mkdirSync(dirname(to), { recursive: true });
    writeFileSync(to, data);
  }
  return list;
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
