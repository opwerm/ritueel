import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import type { ReactElement } from 'react';
import { AppProvider } from '../engine/context';
import type { Engine, Preview, View } from '../engine/types';
import { Plan, Result } from '../screens/Make';
import { wordsOf } from '../testkit';
import { WANT } from '../try/testkit';
import type { ProgramEngine } from './engine';
import * as form from './form';
import { programOutfit } from './outfit';
import { Program } from './Program';

// The states that the program recorded in its own tests (testdata/app-views): each has the form of form.ts, and each can be drawn.
// A name that begins with "preview-" is a Preview, one with "change-" a plan of a change, every other file is a View. Until the files are there, form.test.ts and
// both.test.tsx stand in with the states of "Try it". APP_VIEWS names another folder, for a program that is not merged yet.

const folder = process.env.APP_VIEWS ?? fileURLToPath(new URL('../../../../testdata/app-views', import.meta.url));
const names = existsSync(folder) ? readdirSync(folder).filter((name) => name.endsWith('.json')) : [];
const read = (name: string): unknown => JSON.parse(readFileSync(`${folder}/${name}`, 'utf8'));
const isPreview = (name: string) => name.startsWith('preview-');
const isChange = (name: string) => name.startsWith('change-');
const EMPTY: View = { owners: [], cards: [], left: [] };

const engineOf = (view: View): Engine => ({ view: () => view, subscribe: () => () => undefined, preview: () => new Promise(() => undefined), change: () => new Promise(() => undefined), act: async () => undefined });
const played = (view: View): ProgramEngine => ({ engine: engineOf(view), standing: () => ({ health: 'well' }), start: () => undefined, end: () => undefined, calm: () => undefined });
const drawn = (element: ReactElement) => renderToStaticMarkup(element).replace(/<style[^>]*>[^<]*<\/style>/g, '');

describe.skipIf(!existsSync(folder))('the recorded states of the program', () => {
  it('are there', () => expect(names.length).toBeGreaterThan(0));

  it.each(names.filter(isChange))('%s has the form of a plan of a change', (name) => {
    expect(form.change(read(name))).toBeUndefined();
  });

  it.each(names.filter((name) => !isPreview(name) && !isChange(name)))('%s has the right form, and the page draws it', (name) => {
    const value = read(name);
    expect(form.view(value)).toBeUndefined();
    const view = value as View;
    const html = drawn(<Program program={played(view)} />);
    expect(html).toContain('<h1');
    expect(html).not.toMatch(/undefined|NaN|\[object/);
    if (view.goal?.open) expect(wordsOf(html)).toContain(view.goal.title);
  });

  it.each(names.filter(isPreview))('%s has the right form, and the plan follows canStart', (name) => {
    const value = read(name);
    expect(form.preview(value)).toBeUndefined();
    const preview = value as Preview;
    const within = (screen: ReactElement) =>
      drawn(
        <AppProvider engine={engineOf(EMPTY)} outfit={programOutfit(played(EMPTY))}>
          {screen}
        </AppProvider>,
      );
    const result = wordsOf(within(<Result want={WANT} change={() => undefined} preview={preview} />));
    for (const text of [...preview.have.map((one) => one.text), ...(preview.notBuilt ?? [])]) expect(result).toContain(text);
    const plan = within(<Plan want={WANT} preview={preview} />);
    expect(/>Start</.test(plan)).toBe(preview.plan.canStart);
    if (!preview.plan.canStart) expect(wordsOf(plan)).toContain(preview.plan.why);
  });
});
