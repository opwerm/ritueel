// The forwards and the headers that Cloudflare reads beside the pages (site/lib/forwards.mjs).
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { forwardProblems, forwards, headerRules, headersFor, policyOf } from '../lib/forwards.mjs';
import { TRY_IT } from '../lib/menu.mjs';

const dist = mkdtempSync(join(tmpdir(), 'forwards-'));
after(() => rmSync(dist, { recursive: true, force: true }));
for (const [page, html] of [['try', '<div id="root"></div>'], ['help', '<h2 id="touch-late">touch-late</h2>']]) {
  mkdirSync(join(dist, page));
  writeFileSync(join(dist, page, 'index.html'), html);
}
const real = (name) => readFileSync(new URL(`../public/${name}`, import.meta.url), 'utf8');

test('the forwards of the site: the old demo leads to "Try it", with and without the last slash', () => {
  assert.deepEqual(
    forwards(real('_redirects')).map(({ from, to, status }) => [from, to, status]),
    [['/demo', TRY_IT, '301'], ['/demo/', TRY_IT, '301']],
  );
  assert.deepEqual(forwardProblems(real('_redirects'), dist), []);
});

test('a forward may lead to a place in a page', () => {
  assert.deepEqual(forwardProblems('/old/ /help/#touch-late 301', dist), []);
});

for (const [name, text, why] of [
  ['a target with no page', '/old/ /nothing/ 301', /line 1: \/old\/ leads to \/nothing\/, and no page is there/],
  ['a target with no such place', '/old/ /help/#nothing 301', /the page has no such place/],
  ['an old address that still has a page', '/try/ /help/ 301', /a page is still built at \/try\//],
  ['the same without the last slash', '/try /help/ 301', /a page is still built at \/try;/],
  ['a target without the last slash', '/old/ /help 301', /is not the address of a page/],
  ['another host', '/old/ https://example.org/ 301', /is not the address of a page/],
  ['a pattern', '/old/* /help/ 301', /is not a plain address/],
  ['a way out of the folder', '/old/ /../help/ 301', /is not the address of a page/],
  ['another status', '/old/ /help/ 302', /has the status "302"/],
  ['no status', '/old/ /help/', /has the status ""/],
  ['one word', '/old/', /a forward is the old address/],
  ['too many words', '/old/ /help/ 301 more', /a forward is the old address/],
  ['the same address twice', '/old/ /help/ 301\n/old/ /try/ 301', /line 2: \/old\/ has two forwards/],
  ['an empty file', '# nothing\n', /holds no forward/],
]) {
  test(`is refused: ${name}`, () => assert.match(forwardProblems(text, dist).join('\n'), why));
}

test('the headers of a path are those of every rule that fits it', () => {
  const rules = headerRules('# a note\n/*\n  A: 1\n  B: x: y\n\n/_astro/*\n  C: 3\n');
  assert.deepEqual(headersFor(rules, '/try/'), { A: '1', B: 'x: y' });
  assert.deepEqual(headersFor(rules, '/_astro/a.js'), { A: '1', B: 'x: y', C: '3' });
});

test('the headers of the site give "Try it" one policy, and cache only /_astro/ for a year', () => {
  const rules = headerRules(real('_headers'));
  assert.ok(headersFor(rules, TRY_IT)['Content-Security-Policy']);
  assert.equal(headersFor(rules, TRY_IT)['Cache-Control'], undefined);
  assert.match(headersFor(rules, '/_astro/x.css')['Cache-Control'], /immutable/);
});

test('a policy is read directive by directive', () => {
  assert.deepEqual([...policyOf("default-src 'none'; script-src 'self' https://a.example;")], [['default-src', ["'none'"]], ['script-src', ["'self'", 'https://a.example']]]);
});
