// The link rule of the site, applied by site/scripts/sync-content.mjs while it copies a page.
//
// A page of docs/ links another file by a path relative to itself (`../learn/what-is-a-root.mdx`,
// `glossary.md#root`), so that the link also works when the file is read on GitHub. The sync
// resolves every such link into the address the copy needs:
//   - a link to a published page becomes the page's address on the site (`/learn/what-is-a-root/`);
//   - a link to a Markdown file of docs/ that is not published becomes the file on GitHub;
//   - a link to any other file of the repository becomes that file on GitHub (`blob`), and a link
//     to a folder becomes the folder on GitHub (`tree`);
//   - a link to nothing is a problem, and so is a form this rule cannot resolve.
// A link that is a site path (`/learn/`) is kept: it stays valid, and a site path to a page that is
// not published still becomes a link to its file on GitHub. A fragment is kept as written, because
// GitHub gives a heading the same id Starlight does.
//
// Every function is pure: what it reads from disk is given by `ctx`, so a test can use made-up
// folders. `ctx` is { root, docsRoot, isPublished(file) }: `root` is the repository root, `docsRoot`
// is <root>/docs, `isPublished(file)` says whether a file of docs/ (a path relative to docs/) is
// a page of the site.
import { realpathSync, statSync } from 'node:fs';
import { join, posix, relative, resolve, sep } from 'node:path';
import { TRY_IT } from './menu.mjs';
import { BRANCH, REPOSITORY, addressOf, fileOfPath, isPublished, repoRoot, unpublishedUrl } from './published.mjs';

/** The context of the real repository: its root, its docs/ and the list of site/published.txt. */
export function defaults() {
  const root = repoRoot();
  return { root, docsRoot: join(root, 'docs'), isPublished: (file) => isPublished(file, root) };
}

const toPosix = (p) => p.split(sep).join('/');

// Is `href` something other than a path of this site: empty, a fragment, another host, any scheme,
// or a query? Such an address is never changed.
function isForeign(href) {
  return !href || href.startsWith('#') || href.startsWith('//') || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(href) || href.includes('?');
}

// Is `child` the folder `parent` or a path below it (both real paths)?
function within(parent, child) {
  const rel = relative(parent, child);
  return rel === '' || (rel !== '..' && !rel.startsWith('..' + sep) && !rel.startsWith('/'));
}

/**
 * What a link `href`, found in the docs file `sourceFile` (a path relative to docs/, with forward
 * slashes), becomes. Returns `{ href }`, the address to write, or `{ problem }`, a short sentence
 * that does not name the file. Rules, in this order:
 *   1. An address that is not a path of this site (see isForeign) is returned as written.
 *   2. The `#fragment` is split off and kept as written.
 *   3. A path that starts with `/` is a site path: unchanged when no file of docs/ is behind it or
 *      when that file is published, else the file on GitHub plus the fragment.
 *   4. Any other path is relative to the folder of `sourceFile` and may climb out of docs/:
 *      nothing there is a problem; a Markdown file of docs/ is its page when published and its file
 *      on GitHub when not; any other file is `blob` on GitHub; a folder is `tree` on GitHub, with
 *      no fragment.
 * Nothing outside `ctx.root` is read, and a path that leaves it is a problem.
 */
export function resolveLink(href, sourceFile, ctx = defaults()) {
  if (isForeign(href)) return { href };
  const hash = href.indexOf('#');
  const path = hash === -1 ? href : href.slice(0, hash);
  const fragment = hash === -1 ? '' : href.slice(hash);

  // "Try it" has one address, and it is TRY_IT of site/lib/menu.mjs.
  if (path === '/demo/') return { href: TRY_IT + fragment };

  if (path.startsWith('/')) {
    const file = fileOfPath(path, ctx.docsRoot);
    if (!file || ctx.isPublished(file)) return { href };
    return { href: unpublishedUrl(file) + fragment };
  }

  // Relative to the folder of the source file; not clamped at docs/.
  const fromDocs = posix.normalize(posix.join(posix.dirname(sourceFile), path));
  const docsDir = toPosix(relative(ctx.root, ctx.docsRoot));
  const fromRoot = posix.normalize(posix.join(docsDir, fromDocs));
  if (fromRoot === '..' || fromRoot.startsWith('../')) return { problem: `links to ${href}, which is outside the repository` };
  const repoPath = fromRoot.replace(/\/+$/, '');
  // The path below docs/, when the target is there (also when the link climbed out and came back).
  const docsPath = repoPath.startsWith(`${docsDir}/`) ? repoPath.slice(docsDir.length + 1) : undefined;

  let st;
  try {
    const root = realpathSync(ctx.root);
    const real = realpathSync(resolve(ctx.root, repoPath));
    if (!within(root, real)) return { problem: `links to ${href}, which is outside the repository` };
    st = statSync(real);
  } catch {
    return { problem: `links to ${href}, and nothing is there` };
  }

  const suffix = repoPath === '' || repoPath === '.' ? '' : `/${repoPath}`;
  if (st.isDirectory()) return { href: `${REPOSITORY}/tree/${BRANCH}${suffix}` };
  if (docsPath !== undefined && /\.mdx?$/.test(docsPath)) {
    return { href: (ctx.isPublished(docsPath) ? addressOf(docsPath) : unpublishedUrl(docsPath)) + fragment };
  }
  return { href: `${REPOSITORY}/blob/${BRANCH}${suffix}${fragment}` };
}

/**
 * The same rule for a hand-written page (src/pages/*.astro) that links a site path: the address to
 * write. Throws an Error when the link has a problem.
 */
export function docsHref(href) {
  const result = resolveLink(href, 'index.md');
  if (result.problem) throw new Error(`docsHref: ${result.problem}`);
  return result.href;
}

/**
 * Tells the lines of a code fence apart, one line at a time. `fence` is null outside a fence, else
 * { char, length } of the fence that was opened; `line` is a line without its end of line (cut a
 * trailing \r first). Returns `{ fence, inCode }`: the state after the line, and whether the line
 * itself is code (the opening line, the lines inside and the closing line). A fence is three or
 * more backticks or tildes; a backtick fence has no backtick in its info string (else it is inline
 * code), and a closing fence is as long as the opening one and has nothing after it.
 */
export function stepFence(fence, line) {
  const mark = /^\s*(`{3,}|~{3,})(.*)$/.exec(line);
  if (fence) {
    if (mark && mark[1][0] === fence.char && mark[1].length >= fence.length && mark[2].trim() === '') return { fence: null, inCode: true };
    return { fence, inCode: true };
  }
  if (mark && !(mark[1][0] === '`' && mark[2].includes('`'))) return { fence: { char: mark[1][0], length: mark[1].length }, inCode: true };
  return { fence: null, inCode: false };
}

const PROBLEM_DEFINITION = 'a reference-style link definition; write the link in the text';
const PROBLEM_ANGLE = 'a link target in angle brackets';
const PROBLEM_PICTURE = 'a picture next to the page is not supported yet';
const PROBLEM_HTML = 'a relative address in HTML; write a Markdown link';

// A reference-style definition: up to three spaces, a label, a colon. `[^name]:` is a footnote.
const DEFINITION = /^ {0,3}\[(?!\^)((?:[^[\]\\]|\\.)+)\]:/;

// Where the paragraph that holds `from` ends: the next blank line, or the end of the text.
function paragraphEnd(s, from) {
  const blank = /\n[ \t\r]*\n/g;
  blank.lastIndex = from;
  const m = blank.exec(s);
  return m ? m.index : s.length;
}

// The start of the run of `n` backticks that closes a code span, searched from `from`, or -1.
function closingTicks(s, from, n) {
  const end = paragraphEnd(s, from);
  for (let j = from; j < end; j++) {
    if (s[j] !== '`') continue;
    let k = j;
    while (s[k] === '`') k++;
    if (k - j === n) return j;
    j = k - 1;
  }
  return -1;
}

// The index of the `]` that closes the `[` at `open`, or -1. Code spans and escapes inside are skipped.
function closingBracket(s, open) {
  const end = paragraphEnd(s, open);
  let depth = 1;
  for (let j = open + 1; j < end; j++) {
    const c = s[j];
    if (c === '\\') j++;
    else if (c === '`') {
      let k = j;
      while (s[k] === '`') k++;
      const close = closingTicks(s, k, k - j);
      j = close === -1 ? k - 1 : close + (k - j) - 1;
    } else if (c === '[') depth++;
    else if (c === ']' && --depth === 0) return j;
  }
  return -1;
}

const skipSpace = (s, at) => {
  while (at < s.length && /\s/.test(s[at])) at++;
  return at;
};

// The inline target that starts at the `(` at `open`: where the destination starts and ends, and
// where the link ends (after its `)`). Null when it is not an inline link target.
function parseTarget(s, open) {
  let at = skipSpace(s, open + 1);
  const start = at;
  let angle = false;
  if (s[at] === '<') {
    angle = true;
    at++;
    while (at < s.length && s[at] !== '>' && s[at] !== '<' && s[at] !== '\n') at += s[at] === '\\' ? 2 : 1;
    if (s[at] !== '>') return null;
    at++;
  } else {
    let depth = 0;
    while (at < s.length && !/\s/.test(s[at])) {
      const c = s[at];
      if (c === '(') depth++;
      else if (c === ')' && depth-- === 0) {
        depth = 0;
        break;
      }
      at += c === '\\' ? 2 : 1;
    }
    if (depth !== 0) return null;
  }
  const destEnd = Math.min(at, s.length);
  at = skipSpace(s, destEnd);
  if (at > destEnd && (s[at] === '"' || s[at] === "'" || s[at] === '(')) {
    const closer = s[at] === '(' ? ')' : s[at];
    at++;
    while (at < s.length && s[at] !== closer) at += s[at] === '\\' ? 2 : 1;
    if (at >= s.length) return null;
    at = skipSpace(s, at + 1);
  }
  if (s[at] !== ')') return null;
  return { angle, start, end: destEnd, after: at + 1 };
}

// The end of the HTML or JSX tag that starts at `open` (the index after its `>`), or -1. A `>` in
// quotes or in braces does not end it.
function tagEnd(s, open) {
  const end = paragraphEnd(s, open);
  let quote = '';
  let braces = 0;
  for (let j = open + 1; j < end; j++) {
    const c = s[j];
    if (quote) {
      if (c === quote) quote = '';
    } else if (braces > 0) {
      if (c === '{') braces++;
      else if (c === '}') braces--;
    } else if (c === '"' || c === "'") quote = c;
    else if (c === '{') braces++;
    else if (c === '>') return j + 1;
  }
  return -1;
}

// The relative `href="…"` and `src="…"` values in one tag: is there one?
function hasRelativeAddress(tag) {
  for (const m of tag.matchAll(/(?<![\w:.-])(?:href|src)\s*=\s*(?:"([^"]*)"|'([^']*)')/gi)) {
    const value = m[1] ?? m[2];
    if (value !== '' && !/^(?:[/#]|[a-zA-Z][a-zA-Z0-9+.-]*:)/.test(value)) return true;
  }
  return false;
}

// One run of text that holds no code fence (lines joined by \n, each with its own \r if it has one):
// its links resolved, its problems found. Returns the new text and the problems with their offsets.
function rewriteChunk(s, sourceFile, ctx) {
  const edits = [];
  const found = [];
  const jumps = new Map(); // where a link target starts -> where the link ends
  let escapedBang = -1;

  // A definition is a line by itself.
  let offset = 0;
  for (const line of s.split('\n')) {
    const m = DEFINITION.exec(line);
    if (m && m[1].trim() !== '') found.push({ at: offset, problem: PROBLEM_DEFINITION });
    offset += line.length + 1;
  }

  for (let i = 0; i < s.length; ) {
    if (jumps.has(i)) {
      i = jumps.get(i);
      continue;
    }
    const c = s[i];
    if (c === '\\') {
      if (s[i + 1] === '!') escapedBang = i + 1;
      i += 2;
    } else if (c === '`') {
      let k = i;
      while (s[k] === '`') k++;
      const close = closingTicks(s, k, k - i);
      i = close === -1 ? k : close + (k - i);
    } else if (c === '<' && s.startsWith('<!--', i)) {
      const close = s.indexOf('-->', i + 4);
      i = close === -1 ? i + 4 : close + 3;
    } else if (c === '<' && /[A-Za-z]/.test(s[i + 1] ?? '')) {
      const end = tagEnd(s, i);
      if (end === -1) {
        i++;
        continue;
      }
      if (hasRelativeAddress(s.slice(i, end))) found.push({ at: i, problem: PROBLEM_HTML });
      i = end;
    } else if (c === '[') {
      const close = closingBracket(s, i);
      const target = close !== -1 && s[close + 1] === '(' ? parseTarget(s, close + 1) : null;
      if (target) {
        const picture = s[i - 1] === '!' && escapedBang !== i - 1;
        const href = s.slice(target.start, target.end);
        if (target.angle) found.push({ at: i, problem: PROBLEM_ANGLE });
        else if (picture) {
          if (!isForeign(href)) found.push({ at: i, problem: PROBLEM_PICTURE });
        } else {
          const result = resolveLink(href, sourceFile, ctx);
          if (result.problem) found.push({ at: i, problem: result.problem });
          else if (result.href !== href) edits.push({ from: target.start, to: target.end, text: result.href });
        }
        // The label is read on (it may hold a picture or a link); the target is not.
        jumps.set(close + 1, target.after);
      }
      i++;
    } else i++;
  }

  let text = '';
  let at = 0;
  for (const e of edits.sort((a, b) => a.from - b.from)) {
    text += s.slice(at, e.from) + e.text;
    at = e.to;
  }
  return { text: text + s.slice(at), found };
}

/**
 * The text of one page of docs/ with its links resolved: `{ text, problems }`. `sourceFile` is the
 * page's path relative to docs/. `problems` is a list of sentences, each starting with its line
 * number and then what was found; none means every link was resolved. Only the target of an
 * inline link changes; the label, the title and every other byte, the line endings included,
 * stay as they are. Left alone: the lines of a code fence, inline code, a link that is not a path of this site, and a site path or a
 * `#fragment` in HTML. Problems: a reference-style link definition, a target in angle brackets, a
 * picture whose target is a path of this site, a relative `href` or `src` in HTML, and whatever
 * resolveLink reports. Each problem is `line <n>: <sentence>`, where <n> is the line on which the
 * link, the definition or the HTML tag starts; the first line of `text` is line `firstLine`.
 */
export function rewriteLinks(text, sourceFile, ctx = defaults(), { firstLine = 1 } = {}) {
  const parts = [];
  const problems = [];
  let chunk = [];
  let chunkLine = firstLine; // the number of the first line of `chunk`
  let lineNumber = firstLine; // the number of the line being read
  const flush = () => {
    if (chunk.length === 0) return;
    const joined = chunk.join('\n');
    const { text: done, found } = rewriteChunk(joined, sourceFile, ctx);
    parts.push(done);
    for (const f of found.sort((a, b) => a.at - b.at)) {
      const before = joined.slice(0, f.at).split('\n').length - 1;
      problems.push(`line ${chunkLine + before}: ${f.problem}`);
    }
    chunk = [];
  };
  let fence = null;
  for (const line of text.split('\n')) {
    const state = stepFence(fence, line.endsWith('\r') ? line.slice(0, -1) : line);
    fence = state.fence;
    if (state.inCode) {
      flush();
      parts.push(line);
    } else {
      if (chunk.length === 0) chunkLine = lineNumber;
      chunk.push(line);
    }
    lineNumber++;
  }
  flush();
  return { text: parts.join('\n'), problems };
}
