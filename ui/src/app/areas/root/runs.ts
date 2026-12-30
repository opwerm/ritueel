// The words of the step with touches that makes the two root keys. How the touches go is said as for the main keys.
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
};
