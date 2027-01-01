// The words of the steps with touches of this area. The first three end a key, and have a page of their own for the yes.
import type { ChangesRun } from '../../engine/changes';
import { list } from '../../lib/words';
import type { RunWords, TouchStep } from '../area';
import { End } from './End';

const EACH = 'Each time, touch the card that blinks, within 15 seconds.';
const touches = (n: number) => (n === 1 ? '1 touch' : `${n} touches`);
const capital = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);

/** What `about` of the step says first: the key that ends, or the word for it. */
const about = (step: TouchStep) => step.about?.[0] ?? 'key';
const gets = (step: TouchStep) => step.about ?? [];
/** The card that signs in a step about another card. */
const signer = (step: TouchStep) => step.cards.find((name) => name !== step.card) ?? step.cards[0] ?? '';

const ends = { next: () => 'Then you type its PIN and say yes.', Ready: End };
const PUBLISHED = 'Published. Whoever updates your key sees it now.';

export const RUNS: Record<ChangesRun, RunWords> = {
  'end-day-keys': {
    ...ends,
    title: (s) => `End the keys of ${s.card}?`,
    go: (s) => `End the keys of ${s.card}`,
    done: (s) => `The keys of ${s.card} are ended.`,
    after: (s) => (s.publishNext ? 'Nobody sees this yet. You publish it later in this plan.' : s.local ? 'ritueel does not publish this. Publish your public key yourself.' : PUBLISHED),
  },
  'change-keys': {
    ...ends,
    next: () => 'Then you say yes with your name.',
    title: (s) => `${s.title}?`,
    go: (s) => s.title,
    done: () => 'Your public key is changed.',
    after: (s) => (s.publishNext ? 'Nobody sees this yet. You publish it later in this plan.' : 'ritueel does not publish this. Publish your public key yourself.'),
  },
  'end-card-key': {
    ...ends,
    title: (s) => `End ${about(s)} on ${s.card}?`,
    go: () => 'End this key',
    done: (s) => `${capital(about(s))} is ended.`,
    after: 'Whoever has a newer copy of your keys sees it.',
  },
  'end-old-key': {
    ...ends,
    title: (s) => `End the old ${about(s)}?`,
    go: (s) => `End the old ${about(s)}`,
    done: (s) => `The old ${about(s)} ${about(s).endsWith('s') ? 'are' : 'is'} ended.`,
    after: (s) => (about(s).startsWith('root') ? 'From now on a machine must have your new root certificate.' : PUBLISHED),
  },
  'add-root-key': {
    title: (s) => `${s.title}.`,
    lead: (s) => `${list(s.cards)}. About ${touches(s.touches)}. ${EACH} If a touch comes too late, this step starts again. Nothing is lost.`,
    next: (s) => `Then ${s.card} gets a new root key.`,
    go: () => 'Begin',
    done: (s) => `${s.card} has a new root key.`,
  },
  'end-root-key': {
    ...ends,
    title: (s) => `End the root key on ${s.card}?`,
    go: () => 'End this key',
    done: (s) => `The root key on ${s.card} is ended.`,
    after: 'From now on a machine must have your new root certificates.',
  },
  'new-main-keys': {
    title: (s) => `${s.title}.`,
    lead: (s) => `About ${touches(s.touches)}, 5 minutes. ${EACH} If a touch comes too late, this step starts again. Nothing is lost.`,
    next: (s) => `Then ritueel makes the two new main keys: about ${touches(s.touches)}, 5 minutes.`,
    go: () => 'Begin',
    done: () => 'The two new main keys are made.',
  },
  'old-key-signs': {
    title: (s) => `${s.title}.`,
    lead: (s) => `${s.cards[0]} holds your old ${about(s)}. ${capital(touches(s.touches))}. After that, whoever trusts the old key can trust ${s.about?.[1] ?? 'the new one'}.`,
    next: (s) => `Then the old ${about(s)} signs for ${s.about?.[1] ?? 'the new one'}.`,
    go: () => 'Begin',
    done: (s) => `The old ${about(s)} has signed for ${s.about?.[1] ?? 'the new one'}.`,
  },
  'day-keys-below': {
    title: (s) => `Make the keys of ${s.card}.`,
    lead: (s) => `${s.about ? `${about(s)} ` : ''}About ${touches(s.touches)}, ${s.touches > 4 ? 3 : 2} minutes. ${EACH}`,
    next: () => 'Then ritueel makes the keys for signing, logging in and mail.',
    go: () => 'Begin',
    done: (s) => `${s.card} can now sign, log in and open mail.`,
  },
  'root-card-keys': {
    title: (s) => `Make the keys of ${s.card}.`,
    lead: (s) => `${s.card} gets ${list(gets(s))}. ${signer(s)} signs for ${gets(s).length > 1 ? 'them' : 'it'}. About ${touches(s.touches)}. ${EACH}`,
    next: (s) => `Then ${s.card} gets its keys.`,
    go: () => 'Begin',
    done: (s) => `${s.card} has its keys.`,
  },
  'renew-dates': {
    title: () => 'Renew your keys.',
    lead: (s) => `${s.cards[0]} signs. About ${touches(s.touches)}. ${EACH}`,
    next: (s) => (s.about ? `Then your keys are valid until ${about(s)}.` : 'Then your keys get new dates.'),
    go: () => 'Begin',
    done: (s) => (s.about ? `Your keys are valid until ${about(s)}.` : 'Your keys have new dates.'),
  },
  'renew-root': {
    title: () => 'Renew your keys.',
    lead: (s) => `${s.cards[0]} signs. About ${touches(s.touches)}. ${EACH}`,
    next: (s) => (s.about ? `Then your certificate root is valid until ${about(s)}.` : 'Then your certificate root gets new dates.'),
    go: () => 'Begin',
    done: (s) => (s.about ? `Your certificate root is valid until ${about(s)}.` : 'Your certificate root has new dates.'),
  },
  'sign-below': {
    title: (s) => `${s.title}.`,
    lead: (s) => `${signer(s)} signs for ${list(gets(s))}. ${capital(touches(s.touches))}. A signing key stays where it is.`,
    next: (s) => `Then ${signer(s)} signs for your signing keys.`,
    go: () => 'Begin',
    done: (s) => `${signer(s)} has signed for ${list(gets(s))}.`,
  },
};
