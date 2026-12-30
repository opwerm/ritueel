// The two files that Cloudflare reads beside the pages: `_redirects`, the forwards from an address that
// left to the page that took its place (record 0023, rule 14), and `_headers`. Plain Node, no
// dependency: the checks of the built site and the server of ui/scripts/serve.mjs read both files here.
import { existsSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';

const lines = (text) =>
  text
    .split('\n')
    .map((line, i) => ({ line: line.trimEnd(), number: i + 1 }))
    .filter(({ line }) => line.trim() !== '' && !line.trimStart().startsWith('#'));

/** The forwards of a `_redirects` file, in order: { from, to, status, number }. A missing part is ''. */
export function forwards(text) {
  return lines(text).map(({ line, number }) => {
    const [from = '', to = '', status = '', ...rest] = line.trim().split(/\s+/);
    return { from, to, status, rest, number };
  });
}

// A plain address of the site: no other host, no query, no pattern and no step up.
const ADDRESS = /^\/(?:[A-Za-z0-9_-][A-Za-z0-9._-]*\/)*(?:[A-Za-z0-9_-][A-Za-z0-9._-]*)?$/;

const pageAt = (dist, address) => {
  const file = join(dist, address, address.endsWith('/') || address === '' ? 'index.html' : '');
  return existsSync(file) && statSync(file).isFile() ? file : undefined;
};

/**
 * The problems of a `_redirects` file against the build in `dist`, as sentences; none means that every
 * forward leads from an address without a page to a page that exists. A target may name a place in the
 * page (`/help/#touch-late`); then the page must have that id. The rules are narrower than what
 * Cloudflare takes, because the site needs no more: a pattern or another host is a problem.
 */
export function forwardProblems(text, dist) {
  const problems = [];
  const all = forwards(text);
  if (all.length === 0) problems.push('_redirects holds no forward');
  const seen = new Set();
  for (const { from, to, status, rest, number } of all) {
    const bad = (why) => problems.push(`_redirects line ${number}: ${why}`);
    if (!to || rest.length > 0) {
      bad('a forward is the old address, the new address and 301');
      continue;
    }
    if (status !== '301') bad(`the forward of ${from} has the status "${status}"; write 301`);
    if (!ADDRESS.test(from)) bad(`${from} is not a plain address of the site`);
    else if (pageAt(dist, `${from.replace(/\/$/, '')}/`) || pageAt(dist, from)) bad(`a page is still built at ${from}; the forward would hide it`);
    if (seen.has(from)) bad(`${from} has two forwards; only the first one counts`);
    seen.add(from);
    const [address, place] = to.split('#');
    if (!ADDRESS.test(address) || !address.endsWith('/')) {
      bad(`${to} is not the address of a page of the site`);
      continue;
    }
    const page = pageAt(dist, address);
    if (!page) bad(`${from} leads to ${to}, and no page is there`);
    else if (place !== undefined && !readFileSync(page, 'utf8').includes(`id="${place}"`)) bad(`${from} leads to ${to}, and the page has no such place`);
  }
  return problems;
}

/** The rules of a `_headers` file: a Map from the path of a rule to its lines `[name, value]`. */
export function headerRules(text) {
  const rules = new Map();
  let current;
  for (const { line } of lines(text)) {
    if (!/^\s/.test(line)) {
      current = line.trim();
      if (!rules.has(current)) rules.set(current, []);
    } else if (current !== undefined) {
      const at = line.indexOf(':');
      rules.get(current).push([line.slice(0, at).trim(), line.slice(at + 1).trim()]);
    }
  }
  return rules;
}

/**
 * The headers of the answer for `path`: every rule that fits it, a path or a path that ends in a star.
 * Cloudflare joins the values of a header that two rules set with a comma, and so does this.
 */
export function headersFor(rules, path) {
  const out = {};
  for (const [rule, headers] of rules) {
    if (!(rule.endsWith('*') ? path.startsWith(rule.slice(0, -1)) : rule === path)) continue;
    for (const [name, value] of headers) out[name] = name in out ? `${out[name]}, ${value}` : value;
  }
  return out;
}

/** The sources of each directive of a Content-Security-Policy, as a Map. */
export const policyOf = (text) =>
  new Map(
    text
      .split(';')
      .map((part) => part.trim())
      .filter(Boolean)
      .map((part) => {
        const [name, ...sources] = part.split(/\s+/);
        return [name, sources];
      }),
  );
