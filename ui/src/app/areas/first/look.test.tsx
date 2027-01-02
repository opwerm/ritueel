import { afterEach, describe, expect, it, vi } from 'vitest';
import { LOOKS, looksFor } from '../../draw/covers';
import type { Shape, View } from '../../engine/types';
import { labelOf, touchWords } from '../../lib/cardwords';
import { drawn, wordsOf } from '../../testkit';
import { createTryEngine } from '../../try/engine';
import { goTo, person, WANT } from '../../try/testkit';
import { wrongWords } from './LookCard';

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

  it('takes no words that print as nothing', () => {
    for (const blank of ['\u115f', '\u1160', '\u2800', '\u3164', '\uffa0']) expect(wrongWords(`desk${blank}`), blank.codePointAt(0)?.toString(16)).toBe('Use only characters that can be seen.');
    expect(wrongWords('the drawer \u00e9')).toBeUndefined();
  });

  it('says in the list why a card cannot be picked, also of one that is busy or cannot be read', () => {
    const view = asked('full');
    const [card] = view.cards;
    if (!view.goal || !card) throw new Error('there is no card');
    const busy = 'Another program uses this card, or it is not ready yet.';
    const unread = 'ritueel could not read this card. Take it out and put it in again.';
    const cards = ['a', 'b', 'c', 'd'].map((id) => ({ ...card, id, name: '', plugged: true }));
    const pick = [{ id: 'a' }, { id: 'b', reading: true }, { id: 'c', reading: true, why: busy }, { id: 'd', why: unread }];
    const html = drawn({ ...view, cards, goal: { ...view.goal, now: { phase: 'pick', pick } } });
    const page = wordsOf(html);
    expect(page).toContain('Reading the card...');
    expect(page).toContain(`Cannot be picked yet. ${busy}`);
    expect(page).toContain(`Cannot be picked. ${unread}`);
    expect(html.match(/<input[^>]*type="radio"[^>]*>/g)?.filter((one) => one.includes('disabled'))).toHaveLength(3);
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
