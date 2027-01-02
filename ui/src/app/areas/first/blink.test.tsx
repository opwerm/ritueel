import { afterEach, describe, expect, it, vi } from 'vitest';
import { Cards } from '../../screens/Cards';
import { drawn, wordsOf } from '../../testkit';
import { createTryEngine } from '../../try/engine';
import { TOUCHED_AFTER } from '../../try/parts/cards';
import { goTo, person, WANT } from '../../try/testkit';

afterEach(() => vi.useRealTimers());

/** Two new cards are plugged in at the step of the first card. */
function picking() {
  vi.useFakeTimers();
  const made = createTryEngine();
  const me = person(made);
  void me.engine.act({ do: 'start', want: WANT });
  goTo(me, 'Make root-a ready', (milliseconds) => vi.advanceTimersByTime(milliseconds));
  me.controls.oneMoreCard();
  me.controls.oneMoreCard();
  expect(me.goal().now.phase).toBe('pick');
  return me;
}

describe('cards that blink in "Try it"', () => {
  it('takes the touched card as a click on it', async () => {
    const me = picking();
    await me.engine.act({ do: 'blink-pick' });
    const { blink } = me.engine.view();
    expect(blink?.waits).toHaveLength(2);
    expect(wordsOf(drawn(me.engine.view()))).toContain('Your new cards blink.');
    const card = blink?.waits[1] ?? '';
    me.controls.touch(card);
    expect(me.goal().now).toMatchObject({ phase: 'look', fresh: card });
    expect(me.engine.view().blink).toBeUndefined();
  });

  it('offers to blink again after it ended by itself', async () => {
    const me = picking();
    await me.engine.act({ do: 'blink-pick' });
    expect(wordsOf(drawn(me.engine.view()))).not.toContain('Blink again');
    const view = me.engine.view();
    const over = { of: 'pick' as const, waits: [], lines: ['No card was touched.'] };
    expect(wordsOf(drawn({ ...view, blink: over }))).toContain('Blink again');
    await me.engine.act({ do: 'blink-stop' });
    expect(me.engine.view().blink).toBeUndefined();
  });

  it('shows one line and no button on "Your cards" when the program says that no card can blink', () => {
    const me = person(createTryEngine());
    me.controls.oneMoreCard();
    const view = me.engine.view();
    const open = wordsOf(drawn(view, <Cards />));
    expect(open).toContain('Which card is this?');
    const off = wordsOf(drawn({ ...view, noBlink: true }, <Cards />));
    expect(off).toContain('Cards can blink here when no plan is running.');
    expect(off).not.toContain('Which card is this?');
    expect(off).not.toContain('Make it blink');
  });

  it('says which card was touched on "Your cards"', async () => {
    vi.useFakeTimers();
    const me = person(createTryEngine());
    me.controls.oneMoreCard();
    await me.engine.act({ do: 'blink-all' });
    const [card] = me.engine.view().blink?.waits ?? [];
    vi.advanceTimersByTime(TOUCHED_AFTER);
    expect(me.engine.view().blink).toMatchObject({ found: card });
  });
});
