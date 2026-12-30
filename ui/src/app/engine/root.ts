// Area "root": the certificate root on two cards, in the cloud and in a locked file, and its root certificate. Signing an
// intermediate is not built yet (see areas/root).
import type { Colour, StepBase, Thing } from './types';

export type RootRun = 'root-keys';

export type RootStep = StepBase &
  (
    | { kind: 'root-name' }
    /** The cloud service or ritueel makes the root key by itself. */
    | { kind: 'root-make'; thing: Thing }
    /**
     * The person saves the root certificate file. `both`: it holds the certificates of two root keys. `newOf`: the name of a
     * root that exists already and has a new file, for example after a lost card.
     */
    | { kind: 'root-certificate'; colour?: Colour; both: boolean; newOf?: string }
    /** The root cards go to their places. Without cards it is the two places with the files (Now.places). */
    | { kind: 'root-away'; cards: string[] }
  );

export type RootAct =
  | { do: 'root-name'; name: string }
  | { do: 'root-certificate-place' }
  | { do: 'root-certificate-save' }
  /** `there` are the cards that are in their places now. The others stay in "Left to do". */
  | { do: 'root-away'; there: string[] };

export type RootLeft = never;
export type RootAsk = never;

/** What the pages of a root show beside the shared state of a step. */
export interface RootNow {
  certificate?: {
    /** The name of the root. */
    root: string;
    until: string;
    /** Where the file will be saved, or is saved. */
    savedIn: string;
  };
}

export const ROOT_NAME_LONGEST = 45;

/** The name goes into a certificate that every machine reads, so it takes few signs. */
export function rootNameProblem(name: string): 'empty' | 'signs' | undefined {
  if (!name) return 'empty';
  return name.length <= ROOT_NAME_LONGEST && /^[A-Za-z0-9]+(?:[ -][A-Za-z0-9]+)*$/.test(name) ? undefined : 'signs';
}
