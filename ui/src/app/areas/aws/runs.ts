// The words of the step with touches that makes a signing key in AWS KMS.
import type { AwsTouchRun } from '../../engine/aws';
import type { RunWords } from '../area';
import { Ready } from './Ready';

export const RUNS: Record<AwsTouchRun, RunWords> = {
  'cloud-key': {
    Ready,
    title: (s) => `${s.title}.`,
    lead: (s) => `${s.cards[0]} holds your published main key. 1 touch, within 15 seconds.`,
    next: () => 'Then AWS KMS makes the signing key, and your main key signs for it.',
    go: () => 'Begin',
    done: () => 'The signing key in AWS KMS is made, and your main key signed for it.',
    after: 'Next: what your release workflow needs, and your keyring file.',
  },
};
