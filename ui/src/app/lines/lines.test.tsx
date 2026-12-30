import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { begin, cardId, doChange } from '../areas/changes/testkit';
import { doPlaceStep, SOFTWARE } from '../areas/places/testkit';
import type { ChangesWant } from '../engine/changes';
import type { Goal, View, Want } from '../engine/types';
import { drawn, wordsOf } from '../testkit';
import { doRootStep, ROOT_WANT } from '../try/parts/root.testkit';
import { goSign, startSign } from '../try/parts/sign.testkit';
import { person, WANT, type Person } from '../try/testkit';
import { rowsOf, type LinesStep } from './words';

// The list of a step with touches, in every goal that has one: its lines add up to the touches of the step, every line has
// words, and what is finished keeps its mark until the step stops.

const wait = (milliseconds: number) => vi.advanceTimersByTime(milliseconds);
beforeAll(() => void vi.useFakeTimers());
afterAll(() => void vi.useRealTimers());

const views: { goal: string; view: View }[] = [];
const keep = (name: string, me: Person) => views.push(...me.seen.map((view) => ({ goal: name, view })));
const started = (want: Want): Person => {
  const me = person();
  void me.engine.act({ do: 'start', want });
  return me;
};
const jumped = (id: string): Person => {
  const me = person();
  me.controls.jump(id);
  return me;
};
const stepOf = (goal: Goal): LinesStep | undefined => {
  const step = goal.steps[goal.at];
  return step?.kind === 'touch' || step?.kind === 'new-card' ? step : undefined;
};
const rows = (me: Person) => {
  const goal = me.goal();
  const step = stepOf(goal);
  if (!step) throw new Error('this step has no list');
  return rowsOf(goal.now.lines ?? [], step);
};
const said = (me: Person) => rows(me).map((row) => `${row.text} (${row.touches})`);

beforeAll(async () => {
  for (const place of ['cards', 'cloud', 'file'] as const) {
    const me = started({ ...WANT, place, days: 2 });
    for (let i = 0; i < 40 && me.engine.view().goal; i++) if (!doPlaceStep(me, wait)) break;
    keep(`first ${place}`, me);
  }
  for (const [place, signPlace] of [['cards', 'cards'], ['cloud', 'cards'], ['cards', 'cloud'], ['file', 'cards']] as const) {
    const me = started({ ...SOFTWARE, place, signPlace });
    for (let i = 0; i < 40 && me.engine.view().goal; i++) if (!doPlaceStep(me, wait)) break;
    keep(`software ${place} ${signPlace}`, me);
  }
  for (const rootCards of ['same', undefined] as const) {
    const me = rootCards ? jumped('made') : person();
    void me.engine.act({ do: 'start', want: { ...ROOT_WANT, ...(rootCards ? { rootCards } : {}) } });
    for (let i = 0; i < 40 && me.engine.view().goal; i++) if (!doRootStep(me, wait)) break;
    keep(`root ${rootCards ?? 'new cards'}`, me);
  }
  const changes: [jump: string, want: (me: Person) => ChangesWant][] = [
    ['made', (me) => ({ goal: 'lost-card', card: cardId(me, 'day-a') })],
    ['made', (me) => ({ goal: 'lost-card', card: cardId(me, 'root-a') })],
    ['owners', (me) => ({ goal: 'lost-card', card: cardId(me, 'root-a') })],
    ['made', () => ({ goal: 'add-card', key: 'me/main' })],
    ['made', () => ({ goal: 'replace', key: 'me/main', place: 'cards' })],
    ['due', () => ({ goal: 'end', key: 'me/old' })],
    ['brought', () => ({ goal: 'end', key: 'me/brought' })],
  ];
  for (const [jump, want] of changes) {
    const me = jumped(jump);
    me.seen.length = 0;
    await begin(me, want(me));
    for (let i = 0; i < 60 && me.engine.view().goal; i++) if (!doChange(me, wait)) break;
    keep(`${jump} ${JSON.stringify(want(me))}`, me);
  }
  const me = person();
  await startSign(me, 'root-cards');
  goSign(me, 'sluis', wait);
  keep('sign', me);
});

describe('the list of a step with touches', () => {
  it('is there in every goal with touches, and adds up to the touches of the step', () => {
    const runs = new Set<string>();
    for (const { goal: name, view } of views) {
      const goal = view.goal;
      const step = goal?.open ? stepOf(goal) : undefined;
      if (!goal || step?.kind !== 'touch') continue;
      const { lines = [], phase } = goal.now;
      const what = `${name}: ${step.title}, ${phase}`;
      runs.add(step.run);
      // Only the end of a key without a card has no touch, and so no list.
      if (step.touches || step.run !== 'end-old-key') expect(lines.length, what).toBeGreaterThan(0);
      expect(lines.reduce((sum, line) => sum + line.touches, 0), what).toBe(step.touches);
      expect(rowsOf(lines, step).reduce((sum, row) => sum + row.touches, 0), what).toBe(step.touches);
      for (const line of lines) {
        expect(line.done, what).toBeLessThanOrEqual(line.touches);
        // A finished line has all its touches, and nothing after an open line is finished.
        if (line.finished) expect(line.done, what).toBe(line.touches);
        if (line.card) expect(step.cards, what).toContain(line.card);
      }
      const open = lines.findIndex((line) => !line.finished);
      if (open >= 0) expect(lines.slice(open).some((line) => line.finished), what).toBe(false);
    }
    expect([...runs].sort()).toEqual(expect.arrayContaining(['day-keys', 'day-keys-below', 'main-keys', 'new-main-keys', 'root-card-keys', 'root-keys', 'sign-key', 'sign-request']));
  });

  it('has words for every line, with the card that is touched', () => {
    for (const { goal: name, view } of views) {
      const step = view.goal?.open ? stepOf(view.goal) : undefined;
      if (!step) continue;
      for (const row of rowsOf(view.goal?.now.lines ?? [], step)) {
        expect(row.text, name).not.toMatch(/undefined|\s{2}|^\s|\s$/);
        if (row.touches > 0) expect(row.text, name).toMatch(step.kind === 'new-card' ? new RegExp(step.card) : new RegExp(step.cards.join('|')));
      }
    }
  });

  it('names the keys and the cards of the first day', () => {
    const me = jumped('main');
    expect(said(me)).toEqual([
      'root-a: set up the card and make its main key (3)',
      'The key on root-a signs its own names (1)',
      'root-b: set up the card and make its main key (3)',
      'The key on root-b signs its own names (1)',
      'root-a vouches for the key on root-b (3)',
      'root-b vouches for the key on root-a (3)',
      'root-a signs the notice that can end its key (3)',
      'root-b signs the notice that can end its key (3)',
    ]);
  });
});

describe('a stop in the middle', () => {
  it('shows what is still to do, with "again" behind a finished line, and what is kept', () => {
    const me = jumped('closed-main');
    const goal = me.goal();
    expect(goal.open).toBe(false);
    const finished = rows(me).filter((row) => row.again).length;
    expect(finished).toBeGreaterThan(0);
    expect(rows(me).some((row) => row.finished)).toBe(false);
    const html = drawn(me.engine.view());
    expect(html.match(/>again</g) ?? []).toHaveLength(finished);
    const words = wordsOf(html);
    expect(words).toContain('Still to do');
    expect(words).toContain('Continue with root-a and root-b');
    expect(words).toContain('ritueel never goes on in the middle of making a key, because it cannot prove what the card did.');
    expect(words).not.toContain('You touched another card');
  });

  it('keeps the first day-to-day card when the second one stopped', () => {
    const me = jumped('closed-day');
    const words = wordsOf(drawn(me.engine.view()));
    expect(words).toContain('Kept');
    expect(words).toContain('Continue with day-b');
    const kept = words.slice(words.indexOf('Kept'), words.indexOf('Still to do'));
    expect(kept).toContain('day-a can now sign, log in and open mail');
    // The second card is set up, and has no keys yet.
    expect(kept).toContain('day-b is ready');
    expect(kept).not.toContain('day-b can now');
  });

  it('says the same for a root', () => {
    const words = wordsOf(drawn(jumped('closed-root').engine.view()));
    expect(words).toContain('Still to do');
    expect(words).toContain('Continue with root-a and root-b');
    expect(words).toContain('signs its own certificate');
  });
});
