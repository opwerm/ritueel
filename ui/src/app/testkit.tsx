// Test help for the pages, used by the tests of the app only. `safePages` takes the Views and the Previews of a walk, marks
// every string in them, draws each page again and looks at the markup. Each area calls it for its own walk, in a test file of
// its own folder.
import { beforeAll, describe, expect, it } from 'vitest';
import type { ReactElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { App } from './App';
import { AppProvider } from './engine/context';
import type { Engine, Preview, View, Want } from './engine/types';
import { Cards } from './screens/Cards';
import { Plan, Result } from './screens/Make';
import { createTryEngine } from './try/engine';
import { tryOutfit } from './try/outfit';

const BAD = String.fromCodePoint(0x202e, 0x200d, 0x0007);
const RAW = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/;
const MARKUP = '<img src=x onerror=alert(1)><script>alert(1)</script>';

/** Fields that choose what is drawn. They are words of the interface and not text. */
const CHOOSES = new Set(['id', 'kind', 'phase', 'way', 'place', 'role', 'colour', 'which', 'why', 'run', 'do', 'from', 'fresh', 'page', 'slug', 'then', 'code']);

function mark<X>(value: X, change: (s: string) => string): X {
  if (Array.isArray(value)) return value.map((one) => (typeof one === 'string' ? change(one) : mark(one, change))) as X;
  if (typeof value !== 'object' || value === null) return value;
  return Object.fromEntries(
    Object.entries(value).map(([key, one]) => {
      // "account" is a choice for a new key ("same", "other"), and a cloud account with names on a step.
      if (CHOOSES.has(key) || (key === 'account' && typeof one === 'string')) return [key, one];
      return [key, typeof one === 'string' ? (one ? change(one) : one) : mark(one, change)];
    }),
  ) as X;
}

const still = (view: View): Engine => ({ view: () => view, subscribe: () => () => undefined, preview: () => new Promise(() => undefined), change: () => new Promise(() => undefined), act: async () => undefined });
const outfit = tryOutfit(createTryEngine());

/** MUI writes its styles into the markup when a page is drawn without a browser. They are not text of the page. */
const noStyle = (html: string) => html.replace(/<style[^>]*>[^<]*<\/style>/g, '');

/** The markup of one page: the page that the View itself opens, or the one that is given. */
export const drawn = (view: View, page?: ReactElement): string => noStyle(markup(view, page));
const markup = (view: View, page?: ReactElement): string =>
  renderToStaticMarkup(
    page ? (
      <AppProvider engine={still(view)} outfit={outfit}>
        {page}
      </AppProvider>
    ) : (
      <App engine={still(view)} outfit={outfit} />
    ),
  );
export const wordsOf = (html: string): string => html.replace(/<[^>]*>/g, '');

export interface Walked {
  views: View[];
  previews?: { want: Want; preview: Preview }[];
  /**
   * Pages with an address of their own, which no View opens by itself. A page that draws more of the engine than its View, for
   * example a plan, is given as a function: it marks the strings of that data with `marked`.
   */
  pages?: { name: string; view: View; page: ReactElement | ((marked: <X>(value: X) => X) => ReactElement) }[];
}

function* drawAll({ views, previews = [], pages = [] }: Walked, change: (s: string) => string): Generator<[name: string, html: string]> {
  for (const [i, view] of views.entries()) {
    const { goal } = view;
    const now = goal ? `${goal.steps[goal.at]?.title}, ${goal.open ? goal.now.phase : 'stopped'}` : 'keys';
    const marked = mark(view, change);
    yield [`${i} ${now}`, drawn(marked)];
    if (!goal) yield [`${i} cards`, drawn(marked, <Cards />)];
  }
  const [any] = views;
  for (const { want, preview } of any ? previews : []) {
    const marked = mark(preview, change);
    yield [`result ${want.way} ${want.place}`, drawn(any as View, <Result want={want} change={() => undefined} preview={marked} />)];
    yield [`plan ${want.way} ${want.place}`, drawn(any as View, <Plan want={want} preview={marked} />)];
  }
  for (const { name, view, page } of pages) yield [name, drawn(mark(view, change), typeof page === 'function' ? page((value) => mark(value, change)) : page)];
}

/** The rules of the texts, as far as a machine can read them. */
const NOT_IN_A_TEXT = [/[–—]/, /\b(simply|just|easy|easily|obviously)\b/i, /works with (OpenBao|cert-manager|sluis)/i, /\bundefined\b|\bNaN\b|\[object /, /One PIN for everything/];

export function safePages(name: string, walk: () => Walked | Promise<Walked>): void {
  describe(`the pages of ${name}`, { timeout: 60_000 }, () => {
    let walked: Walked = { views: [] };
    beforeAll(async () => {
      walked = await walk();
    });

    it('draw a hostile sign as a code, never raw', () => {
      const raw: string[] = [];
      let codes = 0;
      let count = 0;
      for (const [page, html] of drawAll(walked, (s) => s + BAD)) {
        count += 1;
        const at = html.search(RAW);
        if (at >= 0) raw.push(`${page}: ${JSON.stringify(html.slice(Math.max(0, at - 60), at + 1))}`);
        if (html.includes('U+202E')) codes += 1;
      }
      expect(raw).toEqual([]);
      expect(count).toBeGreaterThan(0);
      // Only the first page of the first day has no string of the engine in it.
      expect(codes).toBeGreaterThan(count * 0.9);
    });

    it('make no element out of a string', () => {
      for (const [page, html] of drawAll(walked, () => MARKUP)) expect(html, page).not.toMatch(/<img\b|<script\b/i);
    });

    it('cut a very long string', () => {
      for (const [page, html] of drawAll(walked, () => 'x'.repeat(5000))) {
        const readable = `${html.replace(/<[^>]*>/g, ' ')} ${[...html.matchAll(/\b(?:aria-label|title)="([^"]*)"/g)].map((m) => m[1]).join(' ')}`;
        expect(Math.max(0, ...[...readable.matchAll(/x{300,}/g)].map((m) => m[0].length)), page).toBeLessThanOrEqual(1200);
      }
    });

    it('show letters of any alphabet as they are, so that a name can be typed as it is shown', () => {
      const html = [...drawAll(walked, (s) => (s === 'Person Example' ? 'Zoë Ћирић 山田' : s))].map(([, h]) => h).join('');
      expect(html).not.toMatch(/U\+[0-9A-F]{4}/);
    });

    it('follow the rules of the texts', () => {
      const wrong: string[] = [];
      for (const [page, html] of drawAll(walked, (s) => s)) {
        const text = wordsOf(html);
        for (const rule of NOT_IN_A_TEXT) {
          const at = text.search(rule);
          if (at >= 0) wrong.push(`${page}: "${text.slice(Math.max(0, at - 40), at + 40)}"`);
        }
      }
      expect(wrong).toEqual([]);
    });
  });
}
