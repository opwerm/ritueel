// The words of the two steps with touches that make a signing key.
import type { PlacesRun } from '../../engine/places';
import type { RunWords } from '../area';

const EACH = 'Each time, touch the card that blinks, within 15 seconds.';

export const RUNS: Record<PlacesRun, RunWords> = {
  'sign-key': {
    title: (s) => `Make the signing key of ${s.card}.`,
    lead: (s) => (s.beside ? `${s.touches} touches. ${EACH}` : `${s.touches} touches: ${s.card} makes its key, and your main key signs for it. ${EACH}`),
    next: (s) => `Then ${s.card} gets its signing key.`,
    go: () => 'Begin',
    done: (s) => `${s.card} can now sign. It cannot log in or open mail.`,
  },
  'bind-key': {
    title: (s) => `The main key signs for ${s.card}.`,
    lead: (s) => `${s.cards[0]} holds your main key. ${s.touches} touches. After that, whoever trusts your main key can trust ${s.card}.`,
    next: (s) => `Then your main key signs for ${s.card}.`,
    go: () => 'Begin',
    done: (s) => `Your main key has signed for ${s.card}.`,
  },
};
