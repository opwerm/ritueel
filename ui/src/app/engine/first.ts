// The first keys on cards: the steps up to the finished day-to-day card, and the steps that every goal shares.
import type { Colour, StepBase, Thing } from './types';

export type FirstRun = 'main-keys' | 'day-keys';

export type FirstStep = StepBase &
  (
    | { kind: 'old-key' }
    | { kind: 'who' }
    | { kind: 'passphrase' }
    /** `nth` counts the new cards of the goal, from 1. */
    | { kind: 'new-card'; card: string; role: 'root' | 'day' | 'sign'; colour: Colour; nth: number }
    /** The typed yes to a plan that signs. `covers` are the titles of the steps that it covers. */
    | { kind: 'yes'; covers: string[] }
    /** `card` is the card that the step is about, `cards` are all that it needs. `only`: no other card may be plugged in. */
    | {
        kind: 'touch';
        run: import('./types').Run;
        card?: string;
        cards: string[];
        only: boolean;
        touches: number;
        /** A key that lives in no card: it signs in this step, or the main key signs for it. */
        beside?: { thing: Thing; signs: boolean };
        /** Words for the sentences of the run, for example what a new card gets. */
        about?: string[];
        /** For a step that asks for a typed yes: what happens after it, one sentence each. */
        sure?: string[];
        /** ritueel publishes nothing after the step, so no word says that it did. */
        local?: boolean;
        /** A later step of the plan publishes what this one did. */
        publishNext?: boolean;
      }
    /**
     * The places for the files that can end a key (Now.places). It comes before the keys are made, because ritueel writes the
     * first copy while it makes them. `isNew`: these files stand beside the ones of an older key.
     */
    | { kind: 'end-places'; isNew?: boolean }
    /** `second`: the first copy is written already (end-places), and this step saves the second one. */
    | { kind: 'files'; isNew?: boolean; second?: boolean }
    /** The last part of making a GPG key: how this computer uses the day-to-day card. The person can leave it for later. */
    | { kind: 'use-card'; card: string }
  );

export type FirstAct =
  | { do: 'old-key-from'; from: 'gpg' | 'file' }
  | { do: 'old-key-file' }
  | { do: 'old-key-other' }
  | { do: 'old-key-none' }
  | { do: 'who'; name: string; address: string }
  | { do: 'change-place'; at: number }
  | { do: 'places-chosen' }
  /** The new card of this step, of the list. An empty card goes back to the list. */
  | { do: 'pick'; card: string; change?: boolean }
  /** How the card of the step looks. With nothing said, the step goes on without it. `card` is the one that the page shows. */
  | { do: 'look'; card: string; look: string; note: string }
  | { do: 'save-files' }
  | { do: 'card-placed'; card: string }
  | { do: 'save-calendar' }
  /** ritueel saves the public key and the commands for GnuPG as files. It changes nothing on the computer. */
  | { do: 'use-save'; card: string }
  /** The person says that this computer uses the card. In the step it goes on, and nothing is left to do about it. */
  | { do: 'card-used'; card: string }
  /** The step goes on, and it stays in "Left to do". */
  | { do: 'card-use-later'; card: string };

export type FirstLeft =
  /** A root card that is not in its place. `apartFrom` is the other card of the pair. A signature names neither. */
  | { kind: 'card-place'; card?: string; apartFrom?: string }
  /** The calendar file is not saved. `failed` after the program could not save it. */
  | { kind: 'calendar'; day: string; failed?: boolean }
  /** The person did not say yet that this computer uses the day-to-day card. */
  | { kind: 'use-card'; card: string };
