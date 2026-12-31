import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { pinField } from '../engine/pin';
import { to } from '../lib/route';
import { drawn, wordsOf } from '../testkit';
import { person, type Person } from '../try/testkit';
import { LockedCard } from './LockedCard';

// A locked root card in "Try it": its page says what is unchanged, asks the passphrase, the new PIN twice and the name of the
// card, and then the plan goes on.

let me: Person;
beforeEach(() => {
  vi.useFakeTimers();
  me = person();
});
afterEach(() => {
  vi.useRealTimers();
});

const page = () => wordsOf(drawn(me.engine.view(), <LockedCard name="root-a" />));
const ask = () => {
  const unlock = me.engine.view().just?.unlock;
  if (!unlock?.ask) throw new Error(`no question: ${unlock?.end}`);
  return unlock.ask;
};

describe('the page of a locked root card', () => {
  it('says what is unchanged and what to do, and has the help code', () => {
    me.controls.jump('locked');
    expect(wordsOf(drawn(me.engine.view()))).toContain('Unlock root-a');
    expect(page()).toContain('root-a is locked.');
    expect(page()).toContain('your keys are still on root-a');
    expect(page()).toContain('pin-locked');
    expect(page()).toContain('root-a cannot be unlocked');
    expect(drawn(me.engine.view(), <LockedCard name="root-a" />)).toContain(`href="${to.area('wrong-card', 'root-a', 'lost')}"`);
  });

  it('asks nothing of a card that has tries left', () => {
    me.controls.jump('stopped');
    const root = me.engine.view().cards.find((c) => c.name === 'root-a');
    me.controls.plug(root?.id ?? '');
    void me.engine.act({ do: 'unlock', card: 'root-a' });
    expect(me.engine.view().just?.unlock?.end).toBe('not-locked');
    expect(page()).toContain('root-a is not locked.');
  });
});

describe('the unlock', () => {
  const PIN = '246802';
  const answers = (card: string) => ({ passphrase: 'made up words only here', [pinField(card)]: PIN, 'pin-again': PIN, 'yes-name': card });

  it('is started by no click alone, refuses a wrong form, and gives the card its tries back', () => {
    me.controls.jump('locked');
    void me.engine.act({ do: 'unlock', card: 'root-a' });
    expect(me.engine.view().just?.unlock?.end).toBe('asks');
    expect(me.answer(ask(), { ...answers('root-a'), 'yes-name': 'root-b' })).toEqual([{ field: 'yes-name', why: 'other-name' }]);
    expect(me.answer(ask(), { ...answers('root-a'), 'pin-again': '135791' })).toEqual([{ field: 'pin-again', why: 'not-same' }]);
    expect(me.answer(ask(), answers('root-a'))).toEqual([]);
    expect(me.engine.view().just?.unlock?.end).toBe('done');
    expect(page()).toContain('root-a is unlocked.');
    // The plan that stopped goes on.
    expect(me.goal().open).toBe(true);
    for (const secret of [PIN, 'made up words only here']) expect(JSON.stringify(me.engine.view())).not.toContain(secret);
  });
});
