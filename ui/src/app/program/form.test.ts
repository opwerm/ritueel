import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ChangesWant } from '../engine/changes';
import type { Act, Place, View, Want, Way } from '../engine/types';
import { createTryEngine, JUMPS } from '../try/engine';
import { doStep, person, WANT } from '../try/testkit';
import { count, list, text } from './check';
import * as form from './form';

// The tables of form.ts against states that are right, and against the same states with one thing wrong.

beforeEach(() => vi.useFakeTimers());
afterEach(() => vi.useRealTimers());

/** As it comes over the border: a member without a value is gone, and a number that JSON does not know is null. */
const sent = <X>(value: X): X => JSON.parse(JSON.stringify(value)) as X;

function* states(): Generator<[string, View]> {
  for (const { id } of JUMPS) {
    const me = person();
    me.controls.jump(id);
    yield [id, me.engine.view()];
    for (let i = 0; i < 20; i++) {
      try {
        if (!doStep(me, (milliseconds) => vi.advanceTimersByTime(milliseconds))) break;
      } catch {
        break;
      }
    }
    for (const [i, view] of me.seen.entries()) yield [`${id}, state ${i}`, view];
  }
  const me = person();
  void me.engine.act({ do: 'start', want: WANT });
  while (doStep(me, (milliseconds) => vi.advanceTimersByTime(milliseconds)));
  for (const [i, view] of me.seen.entries()) yield [`first key, state ${i}`, view];
}

const WAYS: Way[] = ['gpg', 'root', 'software'];
const PLACES: Place[] = ['cards', 'cloud', 'file'];

describe('what the program sends', () => {
  it('every state of the made-up engine has the right form', () => {
    const wrong = new Set<string>();
    let seen = 0;
    for (const [name, view] of states()) {
      seen += 1;
      const at = form.view(sent(view));
      if (at) wrong.add(`${name}: ${at}`);
    }
    expect([...wrong].slice(0, 20)).toEqual([]);
    expect(seen).toBeGreaterThan(150);
  });

  it('every plan of the made-up engine has the right form', async () => {
    const made = createTryEngine();
    for (const { id } of JUMPS) {
      made.controls.jump(id);
      for (const way of WAYS) {
        for (const place of PLACES) {
          const want: Want = { ...WANT, way, place, old: way === 'gpg' };
          expect(form.wanted(want)).toBeUndefined();
          expect(form.preview(sent(await made.engine.preview(want))), `${id} ${way} ${place}`).toBeUndefined();
        }
      }
      const { changes } = made.engine.view();
      const [key, card] = [changes?.keys[0]?.id, changes?.cards[0]?.id];
      if (!key || !card) continue;
      const wants: ChangesWant[] = [
        { goal: 'lost-card', card },
        { goal: 'card-up', card },
        { goal: 'add-card', key },
        { goal: 'renew', key },
        { goal: 'replace', key, place: 'cards' },
        { goal: 'replace', key, place: 'cloud', account: 'other' },
        { goal: 'end', key },
        { goal: 'stolen', key },
        { goal: 'stolen', key, card },
        { goal: 'sign', key },
        { goal: 'practise', way: 'gpg' },
      ];
      for (const want of wants) {
        expect(form.wanted(want)).toBeUndefined();
        // Not each key can do each of them. The engine then gives no plan at all.
        const plan = await made.engine.change(want).catch(() => undefined);
        if (plan) expect(form.change(sent(plan)), `${id} ${want.goal}`).toBeUndefined();
      }
    }
  });
});

describe('what is not right', () => {
  const whole = () => {
    const me = person();
    me.controls.jump('goal');
    void me.engine.act({ do: 'start', want: WANT });
    return sent(me.engine.view());
  };
  /** Every object in a value, with its place. */
  function* objects(value: unknown, at = ''): Generator<[string, Record<string, unknown>]> {
    if (typeof value !== 'object' || value === null) return;
    if (!Array.isArray(value)) yield [at, value as Record<string, unknown>];
    for (const [name, one] of Object.entries(value)) yield* objects(one, `${at}.${name}`);
  }

  it('a null, a strange member and a number with a part are found wherever they stand', () => {
    const view = whole();
    expect(form.view(view)).toBeUndefined();
    let tried = 0;
    for (const [at, bag] of objects(view)) {
      for (const [name, was] of Object.entries(bag)) {
        for (const bad of [null, typeof was === 'number' ? 1.5 : 7, typeof was === 'number' ? -1 : Number.NaN]) {
          bag[name] = bad;
          expect(form.view(view), `${at}.${name} is ${bad}`).toBeDefined();
          tried += 1;
        }
        bag[name] = was;
      }
      bag.strange = 'x';
      expect(form.view(view), `${at}.strange`).toBeDefined();
      delete bag.strange;
    }
    expect(form.view(view)).toBeUndefined();
    expect(tried).toBeGreaterThan(200);
  });

  it('a step or a part that is not there', () => {
    const view = whole();
    if (!view.goal) throw new Error('there is no goal');
    const { goal } = view;
    expect(form.view({ ...view, goal: { ...goal, at: goal.steps.length } })).toBe('.goal.at is no step');
    expect(form.view({ ...view, goal: { ...goal, steps: [], at: 0 } })).toBeDefined();
    expect(form.view({ ...view, goal: { ...goal, parts: goal.parts.slice(0, 1) } })).toBe('.goal.steps name a part that is not there');
  });

  it('something that only looks like an object, a list or a number', () => {
    for (const bad of [undefined, null, 0, '', 'x', [], [[]], true]) expect(form.view(bad)).toBeDefined();
    expect(list(text)({ length: 0 })).toBeDefined();
    for (const bad of ['1', 2 ** 53, Infinity, -1, 0.5]) expect(count(bad)).toBeDefined();
    expect(form.act({ do: 'toString' })).toBeDefined();
    expect(form.act(JSON.parse('{"do":"stop","__proto__":{}}'))).toBeDefined();
  });

  it('a choice with names that no list can hold, or a folder in no place', () => {
    const me = person();
    me.controls.jump('made');
    void me.engine.act({ do: 'open-folder' });
    void me.engine.act({ do: 'choose-open', place: '/media/person/SAFE-1', names: [] });
    const view = sent(me.engine.view());
    expect(form.view(view)).toBeUndefined();
    const { choose } = view;
    const folder = choose?.folder;
    if (!choose || !folder) throw new Error('there is no folder');
    const wrong = (change: object) => form.view({ ...view, choose: { ...choose, ...change } });
    for (const name of ['', '.ssh', '..', 'a/b', '/etc']) {
      expect(wrong({ folder: { ...folder, names: [name] } }), name).toBeDefined();
      expect(wrong({ folder: { ...folder, entries: [{ name, folder: true }] } }), name).toBeDefined();
      expect(form.act({ do: 'choose-open', place: folder.place, names: [name] }), name).toBeDefined();
      expect(form.act({ do: 'choose-use', place: folder.place, names: [name] }), name).toBeDefined();
    }
    expect(wrong({ folder: { ...folder, place: '/etc' } })).toBe('.choose.folder is in no place');
    expect(wrong({ folder: { ...folder, place: 'relative' } })).toBeDefined();
    expect(wrong({ kind: 'anything' })).toBeDefined();
    expect(wrong({ why: 'broken' })).toBeDefined();
    expect(wrong({ places: [{ kind: 'stick', name: 'x', path: '' }] })).toBeDefined();
    const deep = Array.from({ length: 34 }, () => 'a');
    expect(form.act({ do: 'choose-open', place: folder.place, names: deep })).toBeDefined();
    expect(form.act({ do: 'choose-open', place: folder.place })).toBeDefined();
    expect(form.act({ do: 'choose-places', place: folder.place })).toBeDefined();
    for (const act of [{ do: 'choose-places' }, { do: 'choose-back' }, { do: 'choose-open', place: folder.place, names: ['keys'] }, { do: 'choose-use', place: folder.place, names: [] }]) {
      expect(form.act(act), act.do).toBeUndefined();
    }
  });

  it('a wish with a member too many, or one that is no wish', () => {
    const right: Act[] = [{ do: 'stop' }, { do: 'ask', kind: 'send', id: 'me/main' }, { do: 'link', to: { page: 'github', kind: 'keys' } }, { do: 'start', want: WANT }];
    for (const act of right) expect(form.act(act)).toBeUndefined();
    for (const act of [{ do: 'stop', now: true }, { do: 'ask', kind: 'open' }, { do: 'link', to: 'https://example.org' }, { do: 'start' }, {}, { do: 'jump' }]) expect(form.act(act), JSON.stringify(act)).toBeDefined();
  });
});
