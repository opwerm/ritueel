// The words of the questions. A question about a PIN names the PIN and the card, because a card also has a PIN for websites.
import { pinField } from '../engine/pin';
import type { Ask, PinWanted, Problem } from '../engine/types';
import { pinName } from '../lib/words';

const capital = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);

export const pinLabel = (pin: PinWanted) => capital(pinName(pin));

/** What the card takes. A root card has a longest PIN that a person can reach. A GPG PIN is only seldom too long. */
const pinSize = ({ which, shortest, longest }: PinWanted) =>
  which === 'gpg' ? `At least ${shortest} characters: gpg accepts no shorter one. Letters too.` : `${shortest} to ${longest} characters: the card accepts no other length.`;

export const NOT_WEBSITES = 'This is not the PIN you use for websites.';

const tries = (n: number) => (n === 1 ? '1 try' : `${n} tries`);

export function newPinHint(pin: PinWanted): string {
  return `${pinSize(pin)} ${NOT_WEBSITES} Write it on paper, not on the card. After ${pin.triesLeft} wrong tries the card locks.`;
}

/** At the last try ritueel says to stop first. */
export const LAST_TRY = 'One try left. Stop and look up the PIN.';
export const pinHint = (pin: PinWanted) => (pin.triesLeft === 1 ? LAST_TRY : `${tries(pin.triesLeft)} left`);

export function pinProblemText(pin: PinWanted, { why, left = 0 }: Problem, isNew: boolean): string {
  const spent = isNew ? '' : ' No try is spent.';
  switch (why) {
    case 'empty':
      return `Type ${pinName(pin)}.`;
    case 'short':
      return pin.which === 'gpg'
        ? `Too short: gpg itself accepts no PIN under ${pin.shortest} characters. Four is enough only for the PIN that you use for websites.${spent}`
        : `Too short. ${pinSize(pin)}${spent}`;
    case 'long':
      return pin.which === 'gpg' ? `Too long: the card accepts no GPG PIN over ${pin.longest} characters.${spent}` : `Too long. ${pinSize(pin)}${spent}`;
    case 'signs':
      return `Use only letters without accents, digits and the signs of a plain keyboard.${spent}`;
    case 'locked':
      return `Wrong PIN. ${pin.card} is locked now.`;
    default:
      return left === 1 ? `Wrong PIN. ${LAST_TRY} If the next try is wrong, the card locks.` : `Wrong PIN. ${tries(left)} left.`;
  }
}

/** What is wrong with the answer of a shared question, in words. An area says it for its own questions (part.ts). */
export function problemText(ask: Ask, problem: Problem): string {
  switch (ask.kind) {
    case 'open':
      return problem.why === 'empty' ? 'Type your passphrase.' : 'This is not your passphrase. Try again.';
    case 'new-passphrase':
      return problem.why === 'not-same' ? 'The two are not the same. Type it again.' : `Use ${ask.shortest} characters or more.`;
    case 'old-key':
      return problem.why === 'empty' ? 'Type the passphrase.' : 'This passphrase does not open the old key. Try again.';
    case 'yes':
      return 'Type the name as it is written here.';
    case 'unlock':
      if (problem.field === 'yes-name') return 'Type the name as it is written here.';
      if (problem.field === 'passphrase') return problem.why === 'empty' ? 'Type the passphrase.' : 'That passphrase did not open the file. No try of the card is used.';
      if (problem.field === 'pin-again') return 'The two entries were not the same.';
      return pinProblemText(ask.pin, problem, true);
    case 'new-pin':
      return pinProblemText(ask.pin, problem, true);
    case 'begin': {
      const pin = ask.pins.find((p) => problem.field === pinField(p.card));
      if (pin) return pinProblemText(pin, problem, false);
      return problem.why === 'empty' ? 'Type the passphrase.' : 'This passphrase does not open the old key. Try again.';
    }
    default:
      return 'This answer is not right. Try again.';
  }
}
