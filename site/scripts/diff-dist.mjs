#!/usr/bin/env node
// Same built site, or what changed: compares two build folders (site/dist of a base and of a head)
// file by file and says either "identical" or exactly which files were added, removed or changed.
// It proves that a change which should not touch the output (a refactor, a dependency bump, a
// moved file) did not.
//
// A file is the same when its path relative to the folder and its bytes are the same. The report is
// plain Markdown: the first line is `built output: identical (N files)` or `built output: C changed,
// A added, R removed (N files compared)`; then the files left out by --ignore, and when the trees
// differ, three lists (added, removed, changed, each sorted by path). For at most 20 changed TEXT
// files (.html, .xml, .json, .txt, .css, .js, .mjs, .svg, .webmanifest, and files named _headers)
// the report shows an excerpt; for the others it shows the path and both sizes, and for a binary
// file also the first 12 hex characters of both sha256.
//
// The excerpt: built HTML is minified to a few lines, so a line diff says nothing. The text is cut
// into tokens at tag boundaries (before each "<", after each ">") and at newlines; the tokens the
// two files share at the start and at the end are dropped; up to 20 tokens of the base (prefixed
// "- ") and up to 20 of the head (prefixed "+ ") are printed, each cut to 200 characters, with the
// count of tokens not shown. A token longer than 200 characters (minified CSS or JS is one) is cut
// around the first character where it differs from the token at the same position on the other
// side (the cut starts 60 characters before it); a token with no partner is cut from its start.
// Every cut is marked with "…".
//
// Exit code: 0 the trees are the same, 1 they differ, 2 it could not judge (wrong arguments, a folder
// is missing, or a tree has fewer than 30 files after --ignore: an empty sweep proves nothing).
//
// --ignore <glob> (may repeat) leaves the matching relative paths out on both sides. "*" matches
// within one folder level (not "/"), "**" across levels ("**/*.map", "pagefind/**"). The report says
// how many files each pattern left out (a file counts for the first pattern that matches it).
//
// The text of the report never holds a line that a CI log scanner reads as a problem: the markers
// "[warn]", "[error]" and "warning:" are written with a space inside ("[ warn ]", "warning :"), also
// when they come from a page's own text.
//
// No npm dependency (Node 22+). Importable: the command line runs only when the file is the entry point.
//
// usage: site/scripts/diff-dist.mjs <base-dist> <head-dist> [--report <file>] [--ignore <glob>]...
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, statSync, writeFileSync } from 'node:fs';
import { dirname, extname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

export const MIN_FILES = 30;
const MAX_EXCERPTS = 20;
const MAX_TOKENS = 20;
const MAX_TOKEN_CHARS = 200;
const CONTEXT_CHARS = 60;
const TEXT_EXTENSIONS = new Set(['.html', '.xml', '.json', '.txt', '.css', '.js', '.mjs', '.svg', '.webmanifest']);
const USAGE = 'usage: site/scripts/diff-dist.mjs <base-dist> <head-dist> [--report <file>] [--ignore <glob>]...';

const byPath = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

function isTextPath(path) {
  const name = path.slice(path.lastIndexOf('/') + 1);
  return name === '_headers' || TEXT_EXTENSIONS.has(extname(name).toLowerCase());
}

// Keep the scanner markers out of everything this script prints.
function clean(text) {
  return text.replace(/\[(warn|error)\]/gi, '[ $1 ]').replace(/warning:/gi, (m) => `${m.slice(0, -1)} :`);
}

// Every file under dir, as a path relative to dir with "/" separators, sorted. A link or a special
// file is an error: the comparison would not say what it compared.
export function listFiles(dir) {
  const out = [];
  const walk = (abs, rel) => {
    for (const entry of readdirSync(abs, { withFileTypes: true })) {
      const path = rel === '' ? entry.name : `${rel}/${entry.name}`;
      if (entry.isDirectory()) walk(join(abs, entry.name), path);
      else if (entry.isFile()) out.push(path);
      else throw new Error(`${path} is neither a file nor a folder (a link or a special file), so it cannot be compared`);
    }
  };
  walk(dir, '');
  return out.sort(byPath);
}

// "*" is any run of characters except "/", "**" any run of characters, "**/" any folders or none.
// The whole relative path must match.
export function globToRegExp(glob) {
  let re = '';
  let i = 0;
  while (i < glob.length) {
    if (glob.startsWith('**/', i)) { re += '(?:.*/)?'; i += 3; }
    else if (glob.startsWith('**', i)) { re += '.*'; i += 2; }
    else if (glob[i] === '*') { re += '[^/]*'; i += 1; }
    else { re += glob[i].replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); i += 1; }
  }
  return new RegExp(`^${re}$`, 's');
}

// The index of the first pattern that matches the path, or -1.
function ignoreIndex(patterns) {
  const regexps = patterns.map(globToRegExp);
  return (path) => regexps.findIndex((r) => r.test(path));
}

// Each file is read once and the two are compared byte for byte. There is no look at the size first,
// so the answer never rests on a look at a file that came before the read.
function differs(baseFile, headFile) {
  return !readFileSync(baseFile).equals(readFileSync(headFile));
}

// Compare the two trees. changed, added and removed are sorted lists of relative paths; ignored has
// one { pattern, count } per --ignore pattern (the files, on either side, it left out); total is the
// number of distinct paths compared.
export function compareTrees(baseDir, headDir, { ignore = [] } = {}) {
  const which = ignoreIndex(ignore);
  const left = new Map();
  const keep = (files) => files.filter((path) => {
    const i = which(path);
    if (i >= 0) left.set(path, i);
    return i < 0;
  });
  const baseFiles = keep(listFiles(baseDir));
  const headFiles = keep(listFiles(headDir));
  const ignored = ignore.map((pattern) => ({ pattern, count: 0 }));
  for (const i of left.values()) ignored[i].count++;
  const inBase = new Set(baseFiles);
  const inHead = new Set(headFiles);
  const removed = baseFiles.filter((p) => !inHead.has(p));
  const added = headFiles.filter((p) => !inBase.has(p));
  const changed = baseFiles.filter((p) => inHead.has(p) && differs(join(baseDir, p), join(headDir, p)));
  const total = new Set([...baseFiles, ...headFiles]).size;
  return { same: changed.length === 0 && added.length === 0 && removed.length === 0, changed, added, removed, ignored, total };
}

// Cut at newlines and tag boundaries; the "<" and ">" stay with their tag. Empty tokens are dropped.
function tokens(text) {
  const out = [];
  let cur = '';
  const flush = () => { if (cur !== '') out.push(cur); cur = ''; };
  for (const c of text) {
    if (c === '\n') flush();
    else if (c === '<') { flush(); cur = '<'; }
    else if (c === '>') { cur += '>'; flush(); }
    else cur += c;
  }
  flush();
  return out;
}

// The part of two texts that differs, as lines: "- token" for the base, "+ token" for the head, and
// a last line with the count of tokens not shown.
export function excerpt(baseText, headText) {
  const a = tokens(baseText);
  const b = tokens(headText);
  let start = 0;
  while (start < a.length && start < b.length && a[start] === b[start]) start++;
  let end = 0;
  while (end < a.length - start && end < b.length - start && a[a.length - 1 - end] === b[b.length - 1 - end]) end++;
  const midA = a.slice(start, a.length - end);
  const midB = b.slice(start, b.length - end);
  if (midA.length === 0 && midB.length === 0) return '(no token differs: only line breaks or empty lines changed)';
  // A token with a partner at the same position (the other side's token) is cut around the first
  // character that differs; a token with none is cut from the start. A cut is marked with "…".
  const cut = (t, other) => {
    let from = 0;
    if (other !== undefined && (t.length > MAX_TOKEN_CHARS || other.length > MAX_TOKEN_CHARS)) {
      let d = 0;
      while (d < t.length && d < other.length && t[d] === other[d]) d++;
      from = Math.max(0, d - CONTEXT_CHARS);
    }
    const body = t.slice(from, from + MAX_TOKEN_CHARS);
    return `${from > 0 ? '…' : ''}${body}${from + MAX_TOKEN_CHARS < t.length ? '…' : ''}`.replace(/\r/g, '\\r');
  };
  const show = (prefix, list, partners) => list.slice(0, MAX_TOKENS).map((t, i) => `${prefix} ${cut(t, partners[i])}`);
  const hiddenA = Math.max(0, midA.length - MAX_TOKENS);
  const hiddenB = Math.max(0, midB.length - MAX_TOKENS);
  return [...show('-', midA, midB), ...show('+', midB, midA), `... ${hiddenA} base tokens and ${hiddenB} head tokens not shown`].join('\n');
}

const sha12 = (buf) => createHash('sha256').update(buf).digest('hex').slice(0, 12);

function fenced(text, indent) {
  const longest = Math.max(0, ...[...text.matchAll(/`+/g)].map((m) => m[0].length));
  const fence = '`'.repeat(Math.max(3, longest + 1));
  return [fence, ...text.split('\n'), fence].map((l) => `${indent}${l}`);
}

// The Markdown report of a result of compareTrees. The folders are read again for sizes, hashes and
// excerpts; without them (a result alone) the lists hold the paths only.
export function report(result, baseDir, headDir) {
  const { changed, added, removed, ignored = [], total } = result;
  const withDirs = baseDir !== undefined && headDir !== undefined;
  const size = (dir, path) => `${statSync(join(dir, path)).size} bytes`;
  const lines = [];
  lines.push(result.same
    ? `built output: identical (${total} files)`
    : `built output: ${changed.length} changed, ${added.length} added, ${removed.length} removed (${total} files compared)`);
  if (ignored.length > 0) {
    lines.push('', 'Left out by --ignore:');
    for (const { pattern, count } of ignored) lines.push(`- \`${pattern}\`: ${count} ${count === 1 ? 'file' : 'files'}`);
  }
  if (!result.same) {
    lines.push('', `## Added (${added.length})`, '');
    if (added.length === 0) lines.push('none');
    for (const p of added) lines.push(withDirs ? `- \`${p}\` (${size(headDir, p)})` : `- \`${p}\``);
    lines.push('', `## Removed (${removed.length})`, '');
    if (removed.length === 0) lines.push('none');
    for (const p of removed) lines.push(withDirs ? `- \`${p}\` (${size(baseDir, p)})` : `- \`${p}\``);
    lines.push('', `## Changed (${changed.length})`, '');
    if (changed.length === 0) lines.push('none');
    let excerpts = 0;
    let skipped = 0;
    for (const p of changed) {
      if (!withDirs) { lines.push(`- \`${p}\``); continue; }
      const base = readFileSync(join(baseDir, p));
      const head = readFileSync(join(headDir, p));
      if (!isTextPath(p)) {
        lines.push(`- \`${p}\`: base ${base.length} bytes (sha256 ${sha12(base)}), head ${head.length} bytes (sha256 ${sha12(head)})`);
      } else if (excerpts < MAX_EXCERPTS) {
        excerpts++;
        lines.push(`- \`${p}\`: base ${base.length} bytes, head ${head.length} bytes`);
        lines.push(...fenced(excerpt(base.toString('utf8'), head.toString('utf8')), '  '));
      } else {
        skipped++;
        lines.push(`- \`${p}\`: base ${base.length} bytes, head ${head.length} bytes`);
      }
    }
    if (skipped > 0) lines.push('', `Excerpts are shown for the first ${MAX_EXCERPTS} changed text files; ${skipped} more have the path and the sizes only.`);
  }
  return clean(`${lines.join('\n')}\n`);
}

function parseArgs(argv) {
  const folders = [];
  const ignore = [];
  let reportFile = null;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--report' || a === '--ignore') {
      const value = argv[++i];
      if (value === undefined || value === '' || value.startsWith('--')) throw new Error(`${a} needs a value`);
      if (a === '--ignore') ignore.push(value);
      else if (reportFile === null) reportFile = value;
      else throw new Error('--report may be given once');
    } else if (a.startsWith('--')) throw new Error(`unknown option ${a}`);
    else folders.push(a);
  }
  if (folders.length !== 2) throw new Error('give exactly two folders: the base and the head');
  return { base: resolve(folders[0]), head: resolve(folders[1]), reportFile: reportFile === null ? null : resolve(reportFile), ignore };
}

// The command line. Returns the exit code.
export function main(argv) {
  const err = (m) => process.stderr.write(clean(`diff-dist: ${m}\n`));
  let args;
  try {
    args = parseArgs(argv);
  } catch (e) {
    err(`${e.message}\n${USAGE}`);
    return 2;
  }
  try {
    const which = ignoreIndex(args.ignore);
    for (const [name, dir] of [['base', args.base], ['head', args.head]]) {
      if (!existsSync(dir) || !statSync(dir).isDirectory()) {
        err(`the ${name} folder ${dir} is not a folder; build the site first`);
        return 2;
      }
      const files = listFiles(dir);
      const kept = files.filter((p) => which(p) < 0).length;
      if (kept < MIN_FILES) {
        err(`the ${name} folder ${dir} has ${kept} files after --ignore (${files.length} before); fewer than ${MIN_FILES} proves nothing`);
        return 2;
      }
    }
    const result = compareTrees(args.base, args.head, { ignore: args.ignore });
    const text = report(result, args.base, args.head);
    process.stdout.write(text);
    if (args.reportFile !== null) {
      mkdirSync(dirname(args.reportFile), { recursive: true });
      writeFileSync(args.reportFile, text);
    }
    return result.same ? 0 : 1;
  } catch (e) {
    err(`could not judge: ${e.message}`);
    return 2;
  }
}

function isEntryPoint() {
  try {
    return process.argv[1] !== undefined && pathToFileURL(realpathSync(process.argv[1])).href === import.meta.url;
  } catch {
    return false;
  }
}

if (isEntryPoint()) process.exitCode = main(process.argv.slice(2));
