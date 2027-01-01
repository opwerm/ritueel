// Area "root": the certificate root on two cards, in the cloud and in a locked file, and its root certificate. Signing an
// intermediate has its own file (sign.ts).
import type { SignAct, SignNow, SignRun, SignStep } from './sign';
import type { Colour, StepBase, Thing } from './types';

export type RootRun = 'root-keys' | SignRun;

export type RootStep = SignStep | MakeStep;

type MakeStep = StepBase &
  (
    /** `labels` are those of the keys that the goal makes. `test`: the certificates carry the mark of test keys. */
    | { kind: 'root-name'; labels?: string[]; test?: boolean }
    /** The cloud service or ritueel makes the root key by itself. */
    | { kind: 'root-make'; thing: Thing }
    /**
     * The person saves the root certificate file. `both`: it holds the certificates of two root keys. `newOf`: the name of a
     * root that exists already and has a new file, for example after a lost card.
     */
    | { kind: 'root-certificate'; colour?: Colour; both: boolean; newOf?: string }
    /** The root cards go to their places. Without cards it is the two places with the files (Now.places). */
    | { kind: 'root-away'; cards: string[]; useNotSaved?: string }
  );

export type RootAct =
  | SignAct
  | { do: 'root-name'; name: string }
  | { do: 'root-certificate-place' }
  | { do: 'root-certificate-save' }
  /** The person says that their machines have the certificate of this root. */
  | { do: 'root-installed'; root: string }
  /** `there` are the cards that are in their places now. The others stay in "Left to do". */
  | { do: 'root-away'; there: string[] };

/** A root certificate that was saved, and that the person did not say is on their machines. `root` is the name of the root. */
export type RootLeft = { kind: 'install-root'; root: string; renewed?: boolean };
export type RootAsk = never;

/** What the pages of a root show beside the shared state of a step. */
export interface RootNow {
  certificate?: {
    /** The name of the root. */
    root: string;
    until: string;
    /** Where the file will be saved, or is saved. */
    savedIn: string;
    /** The SHA-256 fingerprint of each certificate in the file. `name`: the card or the key, "" when there is one only. */
    prints: { name: string; text: string }[];
  };
  sign?: SignNow;
}

export const ROOT_NAME_LONGEST = 45;

/** The name goes into a certificate that every machine reads, so it takes few signs. */
export function rootNameProblem(name: string): 'empty' | 'signs' | undefined {
  if (!name) return 'empty';
  return name.length <= ROOT_NAME_LONGEST && /^[A-Za-z0-9]+(?:[ -][A-Za-z0-9]+)*$/.test(name) ? undefined : 'signs';
}

/** What the certificates of a root with this name will be called. ritueel adds " Root " and a label to the name. */
export const rootCertificateNames = (name: string, labels: readonly string[], test?: boolean): string[] =>
  labels.map((label) => `${name.trim()} Root ${label}${test ? ' (TEST ONLY)' : ''}`);

/** The name ends in the word that ritueel adds itself. It is a hint only: the name is sent as typed. */
export const endsInRoot = (name: string): boolean => /(^|[ -])root *$/i.test(name);
