import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import lists from '../guide/lists.json';
import { GUIDES_ONLINE, HELP_CODES, isOnline, pathOf } from './lib/links';
import { deadEnd, placesOf, PUBLISHED } from './lib/testkit';

// The app links into the site: a help code, and the guide of a goal. Neither may lead to a missing page or a missing place in a
// page. The links that the pages really draw are followed in links.test.tsx.

const APP = fileURLToPath(new URL('.', import.meta.url));
const source = readdirSync(APP, { recursive: true, encoding: 'utf8' })
  .filter((f) => /\.tsx?$/.test(f) && !/\.test\.tsx?$|testkit\.tsx?$/.test(f))
  .map((f) => ({ f, text: readFileSync(APP + f, 'utf8') }));

describe('the links of the app into the site', () => {
  it('every help code has its place on the help page, and the page has no other code', () => {
    expect(PUBLISHED).toContain('help.md');
    expect(HELP_CODES.map((code) => deadEnd(pathOf({ page: 'help', code }))).filter(Boolean)).toEqual([]);
    expect(placesOf('help.md').sort()).toEqual([...HELP_CODES].sort());
  });

  it('every help code is shown by a page of the app, and only HelpLine makes such a link', () => {
    const pages = source.filter(({ f }) => f !== 'lib/links.ts');
    expect(HELP_CODES.filter((code) => !pages.some(({ text }) => text.includes(`'${code}'`) || text.includes(`"${code}"`)))).toEqual([]);
    expect(pages.filter(({ text }) => /page: 'help'/.test(text)).map(({ f }) => f).sort()).toEqual(['engine/types.ts', 'ui/bits.tsx']);
  });

  it('the guides that the app links are pages of the site', () => {
    expect(GUIDES_ONLINE.map((slug) => deadEnd(pathOf({ page: 'guide', slug }))).filter(Boolean)).toEqual([]);
  });

  it('a guide of a goal that gets a page on the site is linked from then on', () => {
    const slugs = lists.goals.map(({ guide }) => guide).filter((guide) => guide.startsWith('guides/'));
    expect(slugs.length).toBeGreaterThan(5);
    const online = [...new Set(slugs)].filter((guide) => PUBLISHED.has(`${guide}.md`)).map((guide) => guide.replace(/^guides\//, ''));
    expect([...GUIDES_ONLINE].sort()).toEqual(online.sort());
  });

  it('a guide without a page is not linked', () => {
    expect(isOnline({ page: 'guide', slug: 'main-keys-on-cards' })).toBe(false);
    expect(isOnline({ page: 'guide', slug: 'sign-an-intermediate' })).toBe(false);
    expect(isOnline({ page: 'help', code: 'touch-late' })).toBe(true);
  });

  it('would find a dead end', () => {
    expect(deadEnd('help#no-such-code')).toMatch(/no such place/);
    expect(deadEnd('guides/main-keys-on-cards/')).toMatch(/no page/);
    expect(deadEnd('guides/openpgp-sign-releases/?way=app')).toMatch(/a query/);
  });
});
