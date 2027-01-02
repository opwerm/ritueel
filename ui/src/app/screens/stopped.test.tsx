import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { doChange } from '../areas/changes/testkit';
import type { ChangesWant } from '../engine/changes';
import { pinField } from '../engine/pin';
import { drawn, wordsOf } from '../testkit';
import { doStep, person, SECRETS, TYPED, WANT, type Person } from '../try/testkit';
import { EndPlan } from './EndPlan';

// A plan that was stopped has a way out: it can be looked around, it can be ended, and it shuts out no other owner.

const wait = (milliseconds: number) => vi.advanceTimersByTime(milliseconds);
let me: Person;
beforeEach(() => {
  vi.useFakeTimers();
  me = person();
});
afterEach(() => vi.useRealTimers());

const words = () => wordsOf(drawn(me.engine.view()));
/** As the page of a plan does: the passphrase first, and then the goal. */
const change = (want: ChangesWant) => void me.answer({ kind: 'open', then: { do: 'change', want } }, { passphrase: TYPED.passphrase });
const stop = () => void me.engine.act({ do: 'stop' });
const endPlan = () => void me.engine.act({ do: 'end-plan' });

/** Makes keys up to the step that needs root-a again, and stops there. */
function stoppedAtRootA(): void {
  me.controls.jump('main');
  stop();
}

describe('a stopped plan', () => {
  it('keeps Keys and Cards, and has a way out', () => {
    stoppedAtRootA();
    const html = drawn(me.engine.view());
    expect(html).toMatch(/aria-label="Your keys and your cards"/);
    expect(words()).toContain('End this plan');
    expect(words()).toContain('Something is wrong with root-a');
    expect(words()).toContain('Continue with root-a');
    expect(html).toContain('href="#/end-plan"');
    expect(html).toContain('href="#/wrong-card/root-a"');
  });

  it('says first what stays, and then what is lost', () => {
    stoppedAtRootA();
    const page = wordsOf(drawn(me.engine.view(), <EndPlan />));
    expect(page).toContain('End this plan?');
    expect(page.indexOf('What stays')).toBeGreaterThan(-1);
    expect(page.indexOf('What is lost')).toBeGreaterThan(page.indexOf('What stays'));
    expect(page).toContain('ritueel erases no card and deletes no file that holds a key');
    expect(page).toContain('Back to the plan');
    // The same lines as after it: what really stays, never a question that was answered.
    const stays = page.slice(page.indexOf('What stays'), page.indexOf('What is lost'));
    expect(stays).toContain('root-a is ready');
    expect(stays).toContain('Your passphrase');
    expect(stays).not.toContain('Say yes to this plan');
    expect(stays).not.toContain('Choose two places');
    for (const secret of SECRETS) expect(page).not.toContain(secret);
  });

  it('is ended, keeps the cards, and says so on the first page', () => {
    stoppedAtRootA();
    const names = me.engine.view().cards.map((c) => c.name);
    endPlan();
    const view = me.engine.view();
    expect(view.goal).toBeUndefined();
    expect(view.cards.map((c) => c.name)).toEqual(names);
    expect(words()).toContain(`The plan “${view.just?.ended?.title}” is ended.`);
    expect(words()).toContain('root-a is ready');
  });

  it('is not ended while its steps are open', () => {
    me.controls.jump('main');
    endPlan();
    expect(me.goal().open).toBe(true);
  });

  it('allows no second plan when there is one owner', () => {
    stoppedAtRootA();
    const id = me.goal().id;
    change({ goal: 'practise', way: 'gpg' });
    void me.answer({ kind: 'open', then: { do: 'start', want: WANT } }, { passphrase: TYPED.passphrase });
    expect(me.goal().id).toBe(id);
    expect(me.goal().open).toBe(false);
  });

  it('of one owner does not shut the others out', () => {
    me.controls.jump('owners');
    change({ goal: 'sign', key: 'company/root-main' });
    const first = me.goal().title;
    stop();
    expect(me.goal().owners).toEqual(['company']);
    change({ goal: 'sign', key: 'lab/root-main' });
    expect(me.goal().open).toBe(true);
    stop();
    expect(me.goal().owners).toEqual(['company', 'lab']);
    expect(me.goal().behind).toBe(first);
    // The same owner again is refused.
    change({ goal: 'sign', key: 'company/root-main' });
    expect(me.goal().open).toBe(false);
    // Ending the one in front brings the other back.
    endPlan();
    expect(me.goal().title).toBe(first);
    expect(me.goal().owners).toEqual(['company']);
  });

  it('comes back when the plan in front of it is finished', () => {
    me.controls.jump('owners');
    change({ goal: 'sign', key: 'company/root-main' });
    const first = me.goal().title;
    stop();
    change({ goal: 'replace', key: 'me/main', place: 'cards' });
    expect(me.goal().open).toBe(true);
    expect(me.goal().title).not.toBe(first);
    for (let i = 0; i < 60 && me.goal().open; i++) if (!doChange(me, wait)) break;
    expect(me.engine.view().goal?.title).toBe(first);
  });

  it('names a locked card as the reason', () => {
    void me.engine.act({ do: 'start', want: WANT });
    for (let i = 0; i < 20 && me.goal().steps[me.goal().at]?.kind !== 'touch'; i++) doStep(me, wait);
    // The PINs were set before, and are asked again after a stop.
    stop();
    const open = me.goal().now.ask;
    if (open?.kind === 'open') me.answer(open, { passphrase: TYPED.passphrase });
    for (const name of me.goal().now.missing ?? []) me.plugCard(name);
    for (let i = 0; i < 3; i++) {
      const asked = me.asks('begin');
      me.answer(asked, { ...Object.fromEntries(asked.pins.map((pin) => [pinField(pin.card), '13572468'])), 'old-passphrase': TYPED.old });
    }
    stop();
    expect(me.goal().now.stop).toEqual({ why: 'locked', card: expect.any(String) });
  });
});
