import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import type { ReactElement } from 'react';
import { App } from '../App';
import { AppProvider } from '../engine/context';
import type { Act, Ask, Engine, PinWanted, Preview, View } from '../engine/types';
import { keepAddress, parse, to, wantIn, withWant } from '../lib/route';
import { Plan } from '../screens/Make';
import { wordsOf } from '../testkit';
import { createTryEngine, JUMPS } from '../try/engine';
import { WANT } from '../try/testkit';
import { actOf, buttonOf, saysOf } from './ask';
import type { ProgramEngine, Standing } from './engine';
import * as form from './form';
import { programOutfit, TROUBLES } from './outfit';
import { PLAIN, Program } from './Program';

const still = (view: View): Engine => ({ view: () => view, subscribe: () => () => undefined, preview: () => new Promise(() => undefined), change: () => new Promise(() => undefined), act: async () => undefined });
const played = (view: View, standing: Standing = { health: 'well' }): ProgramEngine => ({ engine: still(view), standing: () => standing, start: () => undefined, end: () => undefined, calm: () => undefined });
const noStyle = (html: string) => html.replace(/<style[^>]*>[^<]*<\/style>/g, '');
const EMPTY = createTryEngine().engine.view();
const page = (view: View, standing?: Standing) => noStyle(renderToStaticMarkup(<Program program={played(view, standing)} />));
const within = (element: ReactElement) =>
  noStyle(
    renderToStaticMarkup(
      <AppProvider engine={still(EMPTY)} outfit={programOutfit(played(EMPTY))}>
        {element}
      </AppProvider>,
    ),
  );

const PIN = (card: string, which: PinWanted['which'] = 'root-card'): PinWanted => ({ card, which, shortest: 6, longest: 8, triesLeft: 3 });
const ASKS: Ask[] = [
  { kind: 'open', then: { do: 'continue' } },
  { kind: 'new-passphrase', shortest: 10 },
  { kind: 'old-key' },
  { kind: 'new-pin', pin: PIN('root-a') },
  { kind: 'begin', pins: [PIN('root-a'), PIN('day-a', 'gpg')], oldKey: true },
  { kind: 'yes', name: 'root-main' },
  { kind: 'end', pins: [PIN('root-b')], name: 'day-a' },
  { kind: 'send', id: 'me/main', which: 'first', names: ['main'], servers: ['keys.example.org'] },
];
const { Question, Link } = programOutfit(played(EMPTY));

describe('a question on the page of the program', () => {
  it('has no field, and one sentence about the page that asks', () => {
    for (const ask of ASKS) {
      const html = within(<Question ask={ask} go="Yes, start" />);
      expect(html, ask.kind).not.toMatch(/<(input|form|textarea|select)\b/);
      expect(html, ask.kind).toContain('on the next page');
    }
  });

  it('is only the button when ritueel begins without a secret', () => {
    const ask: Ask = { kind: 'begin', pins: [], oldKey: false };
    expect(wordsOf(within(<Question ask={ask} go="Begin" />))).toBe('Begin');
  });

  it('names each PIN with its card', () => {
    expect(saysOf(ASKS[4] as Ask)).toBe('You type the PIN of root-a, the GPG PIN of day-a and the passphrase of the old key on the next page.');
    expect(saysOf(ASKS[6] as Ask)).toBe('You say yes on the next page: you type the name “day-a” there, and the PIN of root-b.');
  });

  it('has no button that looks like the yes: the click is none', () => {
    for (const ask of ASKS) expect(buttonOf(ask, 'Start'), ask.kind).toBe(['yes', 'end', 'send'].includes(ask.kind) ? 'Ask for my yes' : 'Start');
  });

  it('sends which question it was and nothing else, or what the passphrase opens', () => {
    const acts: Act[] = ASKS.map((ask) => actOf(ask, 'c7'));
    expect(acts[0]).toEqual({ do: 'continue' });
    // The card that the page shows, so that a late press gives its PIN to no other one. No other question names a card.
    expect(acts[3]).toEqual({ do: 'ask', kind: 'new-pin', card: 'c7' });
    expect(JSON.stringify(acts).match(/c7/g)).toHaveLength(1);
    expect(acts[7]).toEqual({ do: 'ask', kind: 'send', id: 'me/main' });
    for (const act of acts) expect(form.act(act)).toBeUndefined();
    expect(JSON.stringify(acts)).not.toMatch(/root-|day-a|shortest/);
  });
});

describe('the page of the program', () => {
  it('has no word of "Try it", no strip and no way to touch a card, wherever a person can be', () => {
    const made = createTryEngine();
    for (const { id } of JUMPS) {
      made.controls.jump(id);
      const view = made.engine.view();
      // "Try it" says itself, as a hint of its engine, that it opens no file. The program has no such hint.
      const sign = view.goal?.now.root?.sign;
      const html = page(sign ? { ...view, goal: { ...view.goal, now: { ...view.goal?.now, root: { sign: { ...sign, hint: undefined } } } } as View['goal'] } : view);
      expect(html, id).toContain('<h1');
      expect(html, id).not.toMatch(/try it|made-up|plugbtn|touchbtn|type="password"/i);
    }
  });

  it('gives a link as a button, because ritueel holds the address', () => {
    const html = within(<Link to={{ page: 'help', code: 'touch-late' }}>help</Link>);
    expect(html).toMatch(/^<button[^>]*type="button"/);
    expect(html).not.toContain('href');
  });

  it('a goal that is not built has no start, and says why', async () => {
    const preview: Preview = await createTryEngine().engine.preview(WANT);
    const plan = { ...preview.plan, canStart: false, why: 'ritueel cannot make these keys yet.' };
    const html = within(<Plan want={WANT} preview={{ ...preview, plan }} />);
    expect(html).toContain('ritueel cannot make these keys yet.');
    expect(html).not.toMatch(/>Start</);
    expect(within(<Plan want={WANT} preview={preview} />)).toMatch(/>Start</);
  });

  it('is empty for a moment, and then says in plain words what is wrong and what to do', () => {
    expect(page(EMPTY, { health: 'starting' })).toBe('');
    for (const health of ['slow', 'lost', 'broken'] as const) {
      const text = wordsOf(page(EMPTY, { health }));
      expect(text).toContain(PLAIN[health].title);
      expect(text).toContain('start ritueel again');
      expect(text.includes('Ask again')).toBe(health === 'lost');
    }
  });

  it('keeps the page and says it at the foot when one wish went wrong', () => {
    for (const trouble of ['slow', 'not-now', 'not-known', 'fault'] as const) {
      const html = page(EMPTY, { health: 'well', trouble });
      expect(html).toContain('What do you want to make?');
      expect(html).toMatch(new RegExp(`role="status".*${TROUBLES[trouble].slice(0, 20)}`));
    }
    expect(page(EMPTY)).toMatch(/role="status"[^>]*><\/div>/);
  });

  it('follows the rules of the texts', () => {
    const texts = [...Object.values(TROUBLES), ...Object.values(PLAIN).flatMap(({ title, text }) => [title, ...text]), ...ASKS.flatMap((ask) => saysOf(ask) ?? [])];
    for (const text of texts) expect(text).not.toMatch(/[–—]|\b(simply|just|easy|easily)\b/i);
  });
});

describe('the choices of the person, when the page is loaded anew', () => {
  it('stand in the address, and come back as they were', () => {
    const wants = [WANT, { ...WANT, days: 2, old: false, cloudSign: true }, { way: 'software', place: 'cloud', days: 0, old: false, cloudSign: false, signPlace: 'cloud', sharedAccount: true, newCards: false }] as const;
    for (const want of wants) {
      for (const address of [to.result(want.way), to.plan(want.way)]) {
        expect(wantIn(withWant(address, want))).toEqual(want);
        // It stays the same page, so the focus and the reader do not start again.
        expect(parse(withWant(address, want))).toEqual(parse(address));
      }
    }
    expect(withWant(to.plan('gpg'), { ...WANT, signPlace: undefined })).toBe('#/make/gpg/plan?place=cards&days=1&old=true&cloudSign=false');
  });

  it('are nothing when the address does not hold all of them in the right form', () => {
    const right = 'place=cards&days=1&old=true&cloudSign=false';
    expect(wantIn(`#/make/gpg?${right}`)).toBeDefined();
    for (const hash of ['', '#/keys', `#/keys?${right}`, '#/make/gpg', `#/make/other?${right}`, ...['place=desk', 'days=-1', 'days=1e9', 'days=', 'old=1', 'cloudSign='].map((bad) => `#/make/gpg?${bad}&${right}`)]) {
      expect(wantIn(hash), hash).toBeUndefined();
    }
  });

  it('change the address without a new entry in the history', () => {
    const calls: unknown[][] = [];
    const was = globalThis.window;
    Object.assign(globalThis, { window: { location: { hash: '#/make/gpg' }, history: { state: null, replaceState: (...args: unknown[]) => calls.push(args) } } });
    keepAddress('#/make/gpg');
    keepAddress('#/make/gpg?days=2');
    Object.assign(globalThis, { window: was });
    expect(calls).toEqual([[null, '', '#/make/gpg?days=2']]);
  });
});

it('the app itself is the same one', () => {
  const app = noStyle(renderToStaticMarkup(<App engine={still(EMPTY)} outfit={programOutfit(played(EMPTY))} />));
  expect(page(EMPTY)).toBe(app);
});
