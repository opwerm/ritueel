import { describe, expect, it } from 'vitest';
import type { CardPage } from '../../engine/cards';
import type { View } from '../../engine/types';
import { drawn, safePages, wordsOf } from '../../testkit';
import { CardPage as CardSheetPage } from '../changes/CardPage';
import { at, cardId } from '../changes/testkit';
import { OnCardPage } from './OnCardPage';

const me = () => {
  const person = at('owners');
  // plugging is a switch: a card that is in stays in
  if (!person.engine.view().cards.find((c) => c.name === 'day-a')?.plugged) person.plugCard('day-a');
  return { person, id: cardId(person, 'day-a') };
};
const page = (view: View, id: string) => wordsOf(drawn(view, <OnCardPage rest={[id]} />));

/** The View with the page of the card, after these acts. */
async function after(...acts: ('card-page' | 'card-mark' | 'card-unmark' | 'card-empty' | 'card-empty-yes')[]) {
  const { person, id } = me();
  for (const act of acts) await person.engine.act({ do: act, card: id });
  return { view: person.engine.view(), id };
}

safePages('the page of one card', async () => {
  const read = await after('card-page');
  const asked = await after('card-page', 'card-empty');
  const views = [read.view, asked.view];
  return { views, pages: [read, asked].map(({ view, id }, i) => ({ name: `on-card ${i}`, view, page: <OnCardPage rest={[id]} /> })) };
});

describe('the page of one card', () => {
  it('is reached from the sheet of the card', () => {
    const { person, id } = me();
    expect(wordsOf(drawn(person.engine.view(), <CardSheetPage rest={[id]} />))).toContain('See what is on it');
  });

  it('shows the card of "Try it" with its PIN, its part and its mark', async () => {
    const { view, id } = await after('card-page');
    const text = page(view, id);
    expect(text).toContain('The card day-a.');
    expect(text).toContain('Test the GPG PIN');
    expect(text).toContain('Empty the GPG part');
    expect(text).toContain('Never empty this card');
  });

  it('asks for a name of a card without one, and of no other', async () => {
    const { view, id } = await after('card-page');
    expect(page(view, id)).not.toContain('Give it a name');
    const shown = view.cardPage as CardPage;
    const unnamed: View = { ...view, cards: view.cards.map((c) => (c.id === id ? { ...c, name: '' } : c)), cardPage: { ...shown, name: '', nameable: true } };
    expect(page(unnamed, id)).toContain('Give it a name');
    expect(drawn(unnamed, <OnCardPage rest={[id]} />)).toContain('<input');
  });

  it('shows an end that is not good as a warning', async () => {
    const { view, id } = await after('card-page');
    const with_ = (warn: boolean): View => ({ ...view, cardPage: { ...(view.cardPage as CardPage), said: { words: 'Wrong.', why: [], warn } } });
    expect(drawn(with_(true), <OnCardPage rest={[id]} />)).toContain('MuiAlert-standardWarning');
    expect(drawn(with_(false), <OnCardPage rest={[id]} />)).toContain('MuiAlert-standardSuccess');
  });

  it('offers no emptying of a marked card', async () => {
    const { view, id } = await after('card-page', 'card-mark');
    const text = page(view, id);
    expect(text).toContain('Take the mark away');
    expect(text).not.toContain('Empty the GPG part');
  });

  it('shows what is lost before the way to the yes, and types no yes itself', async () => {
    const { view, id } = await after('card-page', 'card-empty');
    const html = drawn(view, <OnCardPage rest={[id]} />);
    expect(wordsOf(html)).toContain('Warning:');
    expect(wordsOf(html)).toContain('Go on to the yes');
    expect(html).not.toContain('<input');
  });

  it('takes no button while ritueel is at work, and has none to stop an emptying', async () => {
    const { view, id } = await after('card-page', 'card-empty');
    const busy: View = { ...view, cardPage: { ...(view.cardPage as CardPage), busy: 'emptying' } };
    const html = drawn(busy, <OnCardPage rest={[id]} />);
    expect(wordsOf(html)).toContain('cannot be stopped');
    expect(html.match(/<button(?![^>]*disabled)[^>]*>/g)).toBeNull();
  });

  it('says what the last act ended with, and offers nothing where a plan waits', async () => {
    const { view, id } = await after('card-page');
    const shown = view.cardPage as CardPage;
    const text = page({ ...view, cardPage: { ...shown, said: { words: 'Wrong. 2 tries left.', why: [] }, waiting: 'A plan waits.', markable: false, parts: [], pins: [] } }, id);
    expect(text).toContain('Wrong. 2 tries left.');
    expect(text).toContain('A plan waits.');
    expect(text).not.toContain('Never empty this card');
  });
});
