// The form of a PIN, checked before a card is asked: a PIN that cannot be right spends no try. What a card takes comes with
// the question (PinWanted), so there is no number here.
import type { PinWanted, Problem } from './types';

/** A PIN is typed on any keyboard: printable ASCII only. */
const PLAIN = /^[\x20-\x7e]*$/;

export function pinProblem(wanted: PinWanted, pin: string): Problem['why'] | undefined {
  if (pin === '') return 'empty';
  if (!PLAIN.test(pin)) return 'signs';
  if (pin.length < wanted.shortest) return 'short';
  if (pin.length > wanted.longest) return 'long';
  return undefined;
}

/** The field of a PIN in an answer. It is also an id in the page, so a sign that is no letter, digit or hyphen becomes its number. */
export const pinField = (card: string): string => `pin-${card.replace(/[^A-Za-z0-9-]/gu, (sign) => `_${sign.codePointAt(0)?.toString(16)}`)}`;
