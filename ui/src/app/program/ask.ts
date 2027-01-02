// What the page of the program does with a question. It draws no field: ritueel asks on a page of its own, where the person
// types the secret or gives the yes. Here stands one sentence about that page, and the button that leads to it.
import type { Act, Ask, PinWanted } from '../engine/types';
import { list, pinName } from '../lib/words';

/** What the button sends. No act holds an answer, and none is a yes. `fresh` is the new card that the page shows. */
export function actOf(ask: Ask, fresh?: string): Act {
  switch (ask.kind) {
    case 'open':
      return ask.then;
    case 'new-pin':
      return { do: 'ask', kind: ask.kind, card: fresh };
    case 'send':
      return { do: 'ask', kind: ask.kind, id: ask.id };
    default:
      return { do: 'ask', kind: ask.kind };
  }
}

const NEXT = 'on the next page';
const yesTo = (name: string, pins: PinWanted[] = []) => `You say yes ${NEXT}: you type the name “${name}” there${pins.length ? `, and ${list(pins.map(pinName))}` : ''}.`;

/** What the person does on the next page. Nothing when ritueel begins without a question. */
export function saysOf(ask: Ask): string | undefined {
  switch (ask.kind) {
    case 'open':
      return `You type your passphrase ${NEXT}, the one that you chose for ritueel.`;
    case 'new-passphrase':
      return `You type it ${NEXT}: ${ask.shortest} characters or more. A few words are fine.`;
    case 'old-key':
      return `You type the passphrase of the old key ${NEXT}.`;
    case 'new-pin':
      return `You type ${pinName(ask.pin)} ${NEXT}.`;
    case 'begin': {
      const wanted = [...ask.pins.map(pinName), ...(ask.oldKey ? ['the passphrase of the old key'] : [])];
      return wanted.length ? `You type ${list(wanted)} ${NEXT}.` : undefined;
    }
    case 'yes':
      return yesTo(ask.name);
    case 'end':
      return yesTo(ask.name, ask.pins);
    case 'unlock':
      return `You type the passphrase, the new PIN twice and the name of the card ${NEXT}.`;
    case 'send':
      return `You say yes ${NEXT}. Nothing is sent before that.`;
  }
}

/**
 * The words of the button. `go` are those of the screen, for the button that is the yes itself, such as "Yes, start" or
 * "Publish". Here the click is no yes (record 0018), so the button says that the question comes.
 */
export const buttonOf = (ask: Ask, go: string): string => (ask.kind === 'yes' || ask.kind === 'end' || ask.kind === 'send' ? 'Ask for my yes' : go);
