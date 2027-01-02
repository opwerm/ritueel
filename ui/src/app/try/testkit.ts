// Test help, used by the tests of the app only: a person who goes through a goal with the made-up engine, step by step and
// without a mistake. The tests add the mistakes.
import { pinField } from '../engine/pin';
import type { Ask, Goal, View, Want } from '../engine/types';
import { createTryEngine, type TryEngine } from './engine';

/** What this person types. None of it may ever be in a View. */
export const TYPED = {
  passphrase: 'made up words only here',
  old: 'words of the old key',
  pins: { 'root-a': '48x29151', 'root-b': '59163720', 'day-a': 'longer PIN 7 with letters' } as Record<string, string>,
};
export const SECRETS = [TYPED.passphrase, TYPED.old, ...Object.values(TYPED.pins)];
export const pinFor = (card: string) => TYPED.pins[card] ?? '77215638';

export const WANT: Want = { way: 'gpg', place: 'cards', days: 1, old: true, cloudSign: false };

export interface Person extends TryEngine {
  /** Every View since the start. */
  seen: View[];
  goal: () => Goal;
  /** The title of the step of now. Without a goal there is none. */
  title: () => string | undefined;
  /** The question of now. It fails when nothing is asked, or something else. */
  asks: <K extends Ask['kind']>(kind: K) => Extract<Ask, { kind: K }>;
  plugNew: () => void;
  plugCard: (name: string) => void;
}

export function person(made: TryEngine = createTryEngine()): Person {
  const { engine, controls } = made;
  const seen = [engine.view()];
  engine.subscribe(() => seen.push(engine.view()));
  const goal = () => {
    const { goal } = engine.view();
    if (!goal) throw new Error('there is no goal');
    return goal;
  };
  const plugOne = (is: (card: View['cards'][number]) => boolean) => {
    const card = engine.view().cards.find(is);
    if (!card) throw new Error('there is no such card');
    controls.plug(card.id);
  };
  return {
    ...made,
    seen,
    goal,
    title: () => {
      const { goal: open } = engine.view();
      return open?.steps[open.at]?.title;
    },
    asks: <K extends Ask['kind']>(kind: K) => {
      const { ask } = goal().now;
      if (ask?.kind !== kind) throw new Error(`"${kind}" is not asked, but ${ask?.kind ?? 'nothing'}`);
      return ask as Extract<Ask, { kind: K }>;
    },
    // A new card is asked how it looks before its PIN: a test that only wants the card skips that.
    plugNew: () => {
      plugOne((c) => !c.name && !c.plugged);
      const now = engine.view().goal?.now;
      if (now?.phase === 'look') void engine.act({ do: 'look', card: now.fresh ?? '', look: '', note: '' });
    },
    plugCard: (name) => plugOne((c) => c.name === name),
  };
}

export const beginFields = (ask: Extract<Ask, { kind: 'begin' }>): Record<string, string> => ({
  ...Object.fromEntries(ask.pins.map((pin) => [pinField(pin.card), pinFor(pin.card)])),
  ...(ask.oldKey ? { 'old-passphrase': TYPED.old } : {}),
});

/** Does the step of now. `wait` lets time pass. False when the goal is finished, or the step has no page yet. */
export function doStep(me: Person, wait: (milliseconds: number) => void): boolean {
  const { goal, asks, answer, engine, controls } = me;
  if (!engine.view().goal) return false;
  const step = goal().steps[goal().at];
  switch (step?.kind) {
    case 'publish': {
      const ask = engine.view().publish?.find((p) => p.id === step.id)?.ask;
      if (ask) answer(ask, { yes: 'on' });
      void engine.act({ do: 'publish-next' });
      return true;
    }
    case 'use-card':
      void engine.act({ do: 'card-used', card: step.card });
      return true;
    case 'root-away':
      void engine.act({ do: 'root-away', there: step.cards });
      return true;
    case 'old-key':
      answer(asks('old-key'), { 'old-passphrase': TYPED.old });
      return true;
    case 'who':
      void engine.act({ do: 'who', name: 'Person Example', address: 'person@example.org' });
      return true;
    case 'passphrase':
      answer(asks('new-passphrase'), { passphrase: TYPED.passphrase, 'passphrase-again': TYPED.passphrase });
      return true;
    case 'new-card':
      if (goal().now.phase === 'plug') me.plugNew();
      if (goal().now.phase === 'pick') void engine.act({ do: 'pick', card: goal().now.pick?.[0]?.id ?? '' });
      if (goal().now.phase === 'look') void engine.act({ do: 'look', card: goal().now.fresh ?? '', look: '', note: '' });
      answer(asks('new-pin'), { [pinField(step.card)]: pinFor(step.card) });
      controls.touch(goal().now.waits?.id ?? '');
      wait(1500);
      return true;
    case 'yes':
      answer(asks('yes'), { 'yes-name': asks('yes').name });
      return true;
    case 'touch':
      for (const name of goal().now.missing ?? []) me.plugCard(name);
      for (const name of goal().now.extra ?? []) me.plugCard(name);
      // A signing key in AWS KMS asks the yes by name on its own page.
      if (goal().now.ask?.kind === 'yes') answer(asks('yes'), { 'yes-name': asks('yes').name });
      else answer(asks('begin'), beginFields(asks('begin')));
      controls.allTouches();
      wait(1800);
      return true;
    case 'aws-signing-settings':
      void engine.act({ do: 'aws-signing-settings', account: '111122223333', region: 'eu-central-1', adminRole: 'admin', signingRole: 'signing', deletionRole: 'deletion' });
      return true;
    case 'aws-sign-in':
      void engine.act({ do: 'aws-profiles', admin: 'example-admin', ceremony: '' });
      void engine.act({ do: 'aws-yes' });
      return true;
    case 'end-places':
      void engine.act({ do: 'places-chosen' });
      return true;
    case 'files':
      void engine.act({ do: 'save-files' });
      wait(1700);
      return true;
    default:
      return false;
  }
}

/** Goes on until the step with this title is the step of now. */
export function goTo(me: Person, title: string, wait: (milliseconds: number) => void): void {
  for (let i = 0; i < 40 && me.title() !== title; i++) if (!doStep(me, wait)) break;
  if (me.title() !== title) throw new Error(`"${title}" was not reached, the step of now is "${me.title()}"`);
}
