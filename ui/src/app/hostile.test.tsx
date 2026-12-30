import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import type { Preview, Problem, View, Want } from './engine/types';
import { pinField } from './engine/pin';
import { problemText } from './question/words';
import { NotYet } from './screens/NotYet';
import { drawn, safePages, wordsOf } from './testkit';
import { createTryEngine, JUMPS } from './try/engine';
import { doStep, person, WANT } from './try/testkit';

// Every string that an engine gives is data. This walk makes the first own GPG key, with the mistakes that change a page,
// and takes every View and every Preview on the way. testkit.tsx marks each string in them and draws each page again. A
// string that a page forgot to pass through T shows up there.

const views: View[] = [];
const previews: { want: Want; preview: Preview }[] = [];

beforeAll(async () => {
  vi.useFakeTimers();
  const wait = (milliseconds: number) => vi.advanceTimersByTime(milliseconds);
  for (const want of [WANT, { ...WANT, old: false, days: 2 }]) {
    const me = person();
    void me.engine.act({ do: 'start', want });
    // Too many cards, a late touch, the wrong card, an unplugged card, a stop.
    for (let i = 0; i < 40 && me.engine.view().goal; i++) {
      const { kind } = me.goal().steps[me.goal().at] ?? {};
      if (kind === 'old-key') {
        void me.engine.act({ do: 'old-key-from', from: 'file' });
        me.answer(me.asks('old-key'), {});
        void me.engine.act({ do: 'old-key-file' });
        me.answer(me.asks('old-key'), { 'old-passphrase': 'x' });
        void me.engine.act({ do: 'old-key-other' });
        void me.engine.act({ do: 'old-key-from', from: 'gpg' });
      }
      if (kind === 'touch') {
        me.controls.oneMoreCard();
        me.controls.oneMoreCard();
        me.engine.view().cards.filter((c) => !c.name && c.plugged).forEach((c) => me.controls.plug(c.id));
        for (const name of me.goal().now.missing ?? []) me.plugCard(name);
        me.answer(me.asks('begin'), Object.fromEntries(me.asks('begin').pins.map((p) => [pinField(p.card), '12345678'])));
        if (me.goal().now.phase === 'run') {
          me.engine.view().cards.filter((c) => c.plugged).forEach((c) => c.id !== me.goal().now.waits?.id && me.controls.touch(c.id));
          me.controls.timeRunsOut();
          void me.engine.act({ do: 'again' });
          me.plugCard(me.goal().now.waits?.name ?? '');
          void me.engine.act({ do: 'again' });
        }
        void me.engine.act({ do: 'stop' });
        me.answer(me.asks('open'), { passphrase: 'made up words only here' });
      }
      if (!doStep(me, wait)) break;
    }
    views.push(...me.seen);
  }
  for (const { id } of JUMPS) {
    const me = person();
    me.controls.jump(id);
    views.push(me.engine.view());
  }
  // Two owners with more than one kind of key: a page that no jump shows yet.
  const made = views.at(-1);
  const [owner] = made?.owners ?? [];
  const [group] = owner?.groups ?? [];
  if (!made || !owner || !group) throw new Error('the last jump has no keys');
  const root = { ...group, way: 'root' as const, name: 'Example Root' };
  views.push({ ...made, left: [], owners: [{ ...owner, groups: [group, root] }, { ...owner, id: 'org', name: 'Example Organisation', groups: [root] }] });

  for (const place of ['cards', 'cloud', 'file'] as const) {
    for (const old of [true, false]) {
      for (const cloudSign of [true, false]) {
        const want: Want = { way: 'gpg', place, days: 2, old, cloudSign };
        previews.push({ want, preview: await createTryEngine().engine.preview(want) });
      }
    }
  }
  const later = createTryEngine();
  later.controls.jump('made');
  previews.push({ want: WANT, preview: await later.engine.preview(WANT) });
});
afterAll(() => vi.useRealTimers());

describe('the walk', () => {
  it('meets every kind of step that has a page, and every phase', () => {
    const goals = views.flatMap((v) => (v.goal?.open ? [v.goal] : []));
    const kinds = new Set(goals.map((g) => g.steps[g.at]?.kind));
    for (const kind of ['old-key', 'who', 'passphrase', 'new-card', 'yes', 'touch', 'files', 'publish', 'root-away'] as const) expect(kinds, kind).toContain(kind);
    const phases = new Set(goals.map((g) => g.now.phase));
    for (const phase of ['form', 'plug', 'pin', 'touch', 'cards', 'ready', 'run', 'missed', 'done'] as const) expect(phases, phase).toContain(phase);
    expect(views.length).toBeGreaterThan(150);
  });
});

safePages('the first GPG key', () => ({ views, previews }));

describe('the words around the pages', () => {
  it('a page that is not built says so', () => {
    expect(wordsOf(drawn(views[0] as View, <NotYet />))).toContain('This page is not part of the app yet.');
  });

  it('a question about a PIN names the PIN and the card, and gives the size that the engine said', () => {
    const pin = { card: 'day-a', which: 'gpg', shortest: 11, longest: 99, triesLeft: 3 } as const;
    const short: Problem = { field: pinField('day-a'), why: 'short' };
    expect(problemText({ kind: 'new-pin', pin }, short)).toContain('the GPG PIN of day-a has 11 to 99 characters');
    expect(problemText({ kind: 'begin', pins: [pin], oldKey: false }, short)).toContain('No try is spent.');
    const root = { ...pin, card: 'root-a', which: 'root-card' } as const;
    expect(problemText({ kind: 'begin', pins: [root], oldKey: false }, { field: pinField('root-a'), why: 'long' })).toContain('the PIN of root-a');
  });
});
