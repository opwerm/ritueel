// What tells one card from the others, in words. The terminal says the same (internal/goalterm, internal/app/looks.go).
import type { Card, Form, Shape } from '../engine/types';

/** The name of a card with how it looks, as every page says it: "root-a (Polka Green)", or the name alone. */
export function labelOf(name: string, card: Pick<Card, 'look' | 'note'> | undefined): string {
  const more = card?.look || card?.note;
  return more ? `${name} (${more})` : name;
}

/** The label of the card with the name, among the cards of a view. */
export const labelIn = (cards: Card[], name: string): string => labelOf(name, cards.find((c) => c.name === name));

/** Where a card is touched. It is said only for a shape that is known. */
export function touchWords(shape: Shape | undefined): string {
  if (shape === 'full') return 'Touch the gold circle.';
  if (shape === '5c') return 'Touch both gold edges.';
  if (shape === 'nano') return 'Touch the gold edge.';
  return 'Touch the gold contact.';
}

const FORMS: Record<Form, string> = {
  a: 'Full size, USB-A',
  'a-nano': 'Small (Nano), USB-A',
  c: 'Full size, USB-C',
  'c-nano': 'Small (Nano), USB-C',
  'c-lightning': 'USB-C and Lightning',
  'a-bio': 'YubiKey Bio, USB-A',
  'c-bio': 'YubiKey Bio, USB-C',
};

export const formWords = (form: Form | undefined): string => (form ? FORMS[form] : '');
export const numberWords = (number: string | undefined): string => (number ? `Number ends …${number}` : '');
