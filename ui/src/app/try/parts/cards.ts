// The page of one card in "Try it": made-up facts of the made-up cards. Nothing is read, typed or deleted.
import type { BlinkView, CardPage } from '../../engine/cards';
import type { Machine, TryPart } from '../part';
import type { MadeCard } from '../world';

export interface CardsWorld {
  page?: CardPage;
  /** The IDs of the cards that are marked "never empty this card". */
  marked: string[];
  /** The cards that blink, or that blinked last. */
  blink?: BlinkView;
}

/** How long it takes until the made-up person touches a card on "Your cards". */
export const TOUCHED_AFTER = 1_500;

/**
 * Cards blink. On the list of a step the visitor touches one with the button on its drawing; on "Your cards" a made-up touch
 * follows by itself.
 */
function blink(machine: Machine, of: BlinkView['of'], card?: string) {
  const state = machine.world.areas.cards;
  const waits = machine.world.cards.filter((c) => c.plugged && (of === 'pick' ? !c.name : of === 'all' || c.id === card)).map((c) => c.id);
  if (waits.length < (of === 'pick' ? 2 : 1)) return;
  const words = {
    pick: 'Your new cards blink. Touch the one for this step, or choose it in the list.',
    card: 'The card blinks. Touch it to stop.',
    all: 'Your cards blink. Touch the one that you want to know.',
  };
  const now: BlinkView = { of, on: true, waits, lines: [words[of]] };
  state.blink = now;
  machine.changed();
  if (of === 'pick') return;
  setTimeout(() => {
    if (machine.world.areas.cards.blink !== now) return;
    machine.world.areas.cards.blink = { of, waits: [], found: waits[0], lines: ['You touched this card.'] };
    machine.changed();
  }, TOUCHED_AFTER);
}
export const freshCards = (): CardsWorld => ({ marked: [] });

const NO_DELETE = 'In ritueel you type the name of the card on the next page now. “Try it” deletes nothing.';
const NO_PIN = 'In ritueel you type the PIN on a page of its own now. “Try it” asks for none.';

function pageOf(card: MadeCard, marked: boolean): CardPage {
  const page: CardPage = { id: card.id, name: card.name, number: card.number, why: [], about: [], parts: [], pins: [], ask: [], markable: true, marked, nameable: !card.name };
  if (!card.plugged) return { ...page, why: ['Plug the card in to see what is on it.'] };
  const root = card.role === 'root';
  const pin = root ? ('piv' as const) : ('gpg' as const);
  const name = root ? 'PIV PIN' : 'GPG PIN';
  return {
    ...page,
    about: [
      { name: 'Model', text: `Firmware ${card.firmware}. Number ends ${card.number}.` },
      { name: 'Parts', text: 'PIV: on. GPG: on. Passkeys: on.' },
      { name: 'Not for ritueel', text: 'One-time codes and the other parts: use Yubico’s tool.' },
    ],
    pins: [{ pin, name, text: `${card.tries} tries left.`, test: card.tries > 1, change: card.tries > 1 }],
    parts: [
      {
        name: 'GPG part',
        lines: [{ text: card.name ? `Keys that ritueel made for ${card.name}.` : 'No key that ritueel knows.' }],
        why: marked
          ? ['You marked this card: never empty it. Take the mark away at the top of this page first: that is a step of its own.']
          : card.name
            ? []
            : ['A card without a name is not emptied here: give it a name first.'],
        ...(card.name && !marked ? { act: 'empty' as const } : {}),
      },
    ],
  };
}

function show(machine: Machine, id: string, more: Partial<CardPage> = {}) {
  const card = machine.world.cards.find((c) => c.id === id);
  if (!card) return;
  const state = machine.world.areas.cards;
  state.page = { ...pageOf(card, state.marked.includes(id)), ...more };
  machine.changed();
}

const said = (words: string) => ({ said: { words, why: [] } });

export const cards: TryPart = {
  acts: {
    'blink-pick': (m) => blink(m, 'pick'),
    'blink-card': (m, { card }) => blink(m, 'card', card),
    'blink-all': (m) => blink(m, 'all'),
    'blink-stop': (m) => {
      if (!m.world.areas.cards.blink) return;
      delete m.world.areas.cards.blink;
      m.changed();
    },
    'card-page': (m, { card }) => show(m, card),
    'card-name': (m, { card, name }) => {
      const made = m.world.cards.find((c) => c.id === card);
      if (made && !made.name && name && !m.world.cards.some((c) => c.name === name)) made.name = name;
      show(m, card);
    },
    'card-mark': (m, { card }) => {
      const state = m.world.areas.cards;
      if (!state.marked.includes(card)) state.marked.push(card);
      show(m, card);
    },
    'card-unmark': (m, { card }) => {
      const state = m.world.areas.cards;
      state.marked = state.marked.filter((id) => id !== card);
      show(m, card, said('The mark is taken away.'));
    },
    'card-pin': (m, { card }) => show(m, card, said(NO_PIN)),
    'card-empty': (m, { card }) =>
      show(m, card, {
        askAct: 'empty',
        ask: [{ text: 'ritueel deletes every key in the GPG part of this card. Nobody can bring them back.', warn: true }],
      }),
    'card-gpg-on': (m, { card }) => show(m, card),
    'card-empty-yes': (m, { card }) => show(m, card, said(NO_DELETE)),
  },
  look: (world, view) => {
    const { page, blink } = world.areas.cards;
    return { ...view, ...(page ? { cardPage: page } : {}), ...(blink ? { blink } : {}) };
  },
};
