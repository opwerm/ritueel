import { afterEach, describe, expect, it, vi } from 'vitest';
import { LOOKS, looksFor } from '../../draw/covers';
import type { Shape, View } from '../../engine/types';
import { labelOf, touchWords } from '../../lib/cardwords';
import { drawn, wordsOf } from '../../testkit';
import { createTryEngine } from '../../try/engine';
import { goTo, person, WANT } from '../../try/testkit';

afterEach(() => vi.useRealTimers());

/** A view with the question "How does this card look?", for the plugged card in the given shape. */
function asked(shape: Shape | undefined): View {
  vi.useFakeTimers();
  const me = person(createTryEngine());
  void me.engine.act({ do: 'start', want: WANT });
  goTo(me, 'Make root-a ready', (milliseconds) => vi.advanceTimersByTime(milliseconds));
  me.controls.oneMoreCard();
  expect(me.goal().now.phase).toBe('look');
  const view = me.engine.view();
  return { ...view, cards: view.cards.map((c) => (c.plugged ? { ...c, shape } : c)) };
}

const words = (shape: Shape | undefined) => wordsOf(drawn(asked(shape)));

describe('how a card looks', () => {
  it('offers only the covers that are sold for the shape of the card', () => {
    const all = Object.keys(LOOKS);
    expect(looksFor(undefined)).toEqual(all);
    expect(looksFor('full')).toEqual(all);
    expect(looksFor('5c')).toEqual(all.slice(0, 11));
    expect(looksFor('nano')).toEqual([]);
    expect(words('full')).toContain('Cyber Sunrise');
    expect(words('5c')).toContain('Polka Green');
    expect(words('5c')).not.toContain('Cyber Sunrise');
    expect(words('nano')).not.toContain('Polka Green');
    expect(words('nano')).toContain('Your own words');
  });

  it('says where the covers can be bought, and that ritueel is not connected with the shop', () => {
    const page = words('full');
    expect(page).toContain('www.yubico.com/product/yubistyle-covers-usb-a-c-nfc/');
    expect(page).toContain('www.yubico.com/product/yubistyle-covers-usb-c/');
    expect(page).toContain('not connected with the shop');
  });

  it('says a card with its look, and a touch by its shape', () => {
    expect(labelOf('root-a', { look: 'Polka Green' })).toBe('root-a (Polka Green)');
    expect(labelOf('root-a', { note: 'desk' })).toBe('root-a (desk)');
    expect(labelOf('root-a', undefined)).toBe('root-a');
    expect(touchWords('full')).toBe('Touch the gold circle.');
    expect(touchWords('5c')).toBe('Touch both gold edges.');
    expect(touchWords('nano')).toBe('Touch the gold edge.');
    expect(touchWords(undefined)).toBe('Touch the gold contact.');
  });
});
