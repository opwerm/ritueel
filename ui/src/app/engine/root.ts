// Area "root": the certificate root on two cards, in the cloud and in a locked file, and its root certificate. Signing an
// intermediate is not built yet (see areas/root).
import type { Colour, Place, StepBase, Thing } from './types';

export type RootRun = 'root-keys';

export type RootStep = StepBase &
  (
    | { kind: 'root-name' }
    /** The person looks at the cloud account that ritueel found, and says yes. */
    | { kind: 'root-account' }
    /** The cloud service or ritueel makes the root key by itself. */
    | { kind: 'root-make'; thing: Thing }
    /** The person saves the root certificate file. `both`: it holds the certificates of two root keys. */
    | { kind: 'root-certificate'; colour?: Colour; both: boolean }
    /** The root cards go to their places. Without cards it is the two places with the files (Now.places). */
    | { kind: 'root-away'; cards: string[] }
  );

export type RootAct =
  | { do: 'root-name'; name: string }
  | { do: 'root-account'; answer: 'yes' | 'show-another' }
  | { do: 'root-certificate-place' }
  | { do: 'root-certificate-save' }
  /** `there` are the cards that are in their places now. The others stay in "Left to do". */
  | { do: 'root-away'; there: string[] };

export type RootLeft = never;
export type RootAsk = never;

/** What the pages of a root show beside the shared state of a step. */
export interface RootNow {
  account?: RootAccount;
  certificate?: {
    /** The name of the root. */
    root: string;
    until: string;
    /** Where the file will be saved, or is saved. */
    savedIn: string;
  };
}

/** The cloud account that ritueel is signed in to. ritueel makes no account and no role: it shows what it found. */
export interface RootAccount {
  name: string;
  number: string;
  service: string;
  maker: string;
  signer: string;
  /** True for the account that ritueel proposes. For another one only the person knows what runs in it. */
  proposed: boolean;
}

/** What the page of a root says about its keys. */
export interface RootFacts {
  place: Place;
  until: string;
  renewBy: string;
  /** Where the person saved the root certificate file. */
  savedIn: string;
  /** One line for each root key: the name of its card, its file or its cloud key, and the fingerprint. */
  keys: { name: string; fingerprint: string }[];
  /** Root cards that are not in their places yet. */
  out: string[];
}

export const ROOT_NAME_LONGEST = 45;

/** The name goes into a certificate that every machine reads, so it takes few signs. */
export function rootNameProblem(name: string): 'empty' | 'signs' | undefined {
  if (!name) return 'empty';
  return name.length <= ROOT_NAME_LONGEST && /^[A-Za-z0-9]+(?:[ -][A-Za-z0-9]+)*$/.test(name) ? undefined : 'signs';
}
