// The words of the steps with touches: the two root keys are made, and a root key signs a certificate. How the touches go for
// the root keys is said as for the main keys.
import type { RootRun } from '../../engine/root';
import type { RunWords } from '../area';
import { RUNS as FIRST } from '../first/runs';

export const RUNS: Record<RootRun, RunWords> = {
  'root-keys': {
    title: () => 'Make the two root keys.',
    lead: FIRST['main-keys'].lead,
    next: (s) => `Then ritueel makes the two root keys: about ${s.touches} touches, 5 minutes.`,
    go: () => 'Begin',
    done: () => 'The two root keys are made.',
  },
  'sign-request': {
    title: (s) => `${s.title}.`,
    lead: (s) => `${s.cards[0]} holds your root key. ${s.touches} touches, each within 15 seconds.`,
    next: (s) => `Then your root signs the certificate of ${s.about?.[0] ?? 'the service'}.`,
    go: () => 'Begin',
    done: () => 'The certificate is signed.',
    after: 'Next: save the answer, and install it.',
  },
};
