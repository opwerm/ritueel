// The words of the two steps with touches that make the first keys.
import type { FirstRun } from '../../engine/first';
import type { RunWords } from '../area';

const EACH = 'Each time, touch the card that blinks, within 15 seconds.';

export const RUNS: Record<FirstRun, RunWords> = {
  'main-keys': {
    title: () => 'Make the two main keys.',
    lead: (s) => `About ${s.touches} touches, 5 minutes. ${EACH} If a touch comes too late, this step starts again. Nothing is lost.`,
    next: (s) => `Then ritueel makes the two main keys: about ${s.touches} touches, 5 minutes.`,
    go: () => 'Begin',
    done: () => 'The two main keys are made.',
  },
  'day-keys': {
    title: (s) => `Make the keys of ${s.card}.`,
    lead: (s) => `About ${s.touches} touches, ${s.beside ? 2 : 3} minutes. ${EACH}`,
    next: () => 'Then ritueel makes the keys for signing, logging in and mail.',
    go: () => 'Begin',
    done: (s) => `${s.card} can now sign, log in and open mail.`,
  },
};
