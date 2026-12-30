// Signing an intermediate, a goal of the area "root": the root signs a request of a service. ritueel never makes the key of
// a service: the program of the service makes it, and a request file for it (record 0024).
import type { Place, StepBase, Thing } from './types';

/** One root key signs the request. about: the name of the service. */
export type SignRun = 'sign-request';

/** The program that holds the intermediate. */
export type ProgramId = 'sluis' | 'openbao' | 'cert-manager';
/** For whom the intermediate makes certificates. */
export type Use = 'servers' | 'clients' | 'both';

export type SignStep = StepBase &
  (
    | { kind: 'sign-program' }
    | { kind: 'sign-get' }
    | { kind: 'sign-open' }
    /** Only for a plain request: it carries no limits that ritueel could trust, so the person sets them. */
    | { kind: 'sign-limits' }
    | { kind: 'sign-compare' }
    /** A root key in the cloud: the account that it is in (Now.account), right before it signs. */
    | { kind: 'sign-cloud'; thing: Thing }
    /** A root key in a locked file: the passphrase again, right before it signs. */
    | { kind: 'sign-unlock'; thing: Thing }
    | { kind: 'sign-answer' }
    | { kind: 'sign-install' }
  );

export type SignAct =
  | { do: 'sign-program'; id: ProgramId }
  | { do: 'sign-other-program' }
  | { do: 'sign-save-steps' }
  | { do: 'sign-have-files' }
  /** The person wants to choose a file. ritueel opens the window for it. */
  | { do: 'sign-choose' }
  /** Files were dropped on the page. These are their names: "Try it" reads no file. The program will need what is in them too. */
  | { do: 'sign-drop'; files: string[] }
  /** It is the right request. For a key in a locked file it also says that ritueel may sign for such keys. */
  | { do: 'sign-request-yes' }
  /** `ranges` are in the one form of engine/ranges, and empty for no IP address. */
  | { do: 'sign-limits'; names: string[]; ranges: string[]; use: Use }
  | { do: 'sign-compared'; same: boolean }
  /** The end of a plan whose request is refused, or whose fingerprints differ. Nothing is signed. */
  | { do: 'sign-end' }
  /** It is the account of the root. */
  | { do: 'sign-cloud-yes' }
  /** What follows the passphrase of a locked file. It does nothing while the file is closed. */
  | { do: 'sign-unlocked' }
  | { do: 'sign-answer-place' }
  | { do: 'sign-answer-save' }
  | { do: 'sign-installed' };

export interface Program {
  id: ProgramId;
  title: string;
  /** What comes from it, in one sentence. */
  summary: string;
  /** Its request carries no proof of where the key lives and no limits. */
  plain: boolean;
  /** What ritueel says about such a request. */
  note?: string;
  /** Nobody tried it with the real program. */
  notTried: boolean;
  /** The version and the day of a run of the steps with the real program. */
  tried?: string;
  /** The button that says that the files are there. */
  have: string;
}

/** One thing that a person does in the other program, with the command for it. The app never copies a command (record 0018). */
export interface HowStep {
  text: string;
  command?: string;
}

/** What a request says. */
export interface SignRequest {
  service: string;
  files: string[];
  /** The names that it may sign for. A request of sluis carries them. */
  names?: string;
  /** Where the key of the service lives, from its proof. A plain request has none. `shared`: in the cloud account of the root. */
  lives?: { place: Place; shared: boolean };
  subject?: string;
  keyType?: string;
  /** For a plain request: the use that it asks for itself. */
  asks?: { which: Use };
  /** For a service that has a certificate: whether the request is over the same key as before. */
  sameKey?: boolean;
}

/** Why ritueel signs nothing for a file. `several`: more than one request at once. */
export type Refused = 'key-type' | 'damaged' | 'no-proof' | 'several' | 'other-service' | 'other-program';

/** The limits that the person set for a plain request. */
export interface Limits {
  names: string[];
  /** The ranges of IP addresses, when the person listed some: without one it signs for no IP address. */
  ranges?: string[];
  which: Use;
}

/** What the limits say beside the use: the names, and the ranges of addresses when there are some. */
export const signsFor = ({ names, ranges = [] }: Limits): string[] => [...names, ...ranges.map((range) => `the addresses ${range}`)];

/** What the pages of this goal show, beside the shared state of a step. */
export interface SignNow {
  programs?: Program[];
  program?: Program;
  /** The service, when it is known: from the request, or because its certificate is renewed. */
  service?: string;
  /** The service has a certificate already, and gets a new one. */
  again?: { until: string };
  /** The steps in the other program, and the name of the file that holds them, when the person saved one. */
  steps?: { list: HowStep[]; saved?: string };
  request?: SignRequest;
  limits?: Limits;
  /** How many files were opened here: a new one is a new page. */
  opened?: number;
  refused?: { why: Refused };
  /** The key lives in a locked file, and the person has not allowed that for a service yet. */
  allowFile?: boolean;
  /** Until when the certificate will be valid. */
  until?: string;
  /** The SHA-256 fingerprint of the key in the request, in groups of four. */
  fingerprint?: string;
  /** The same key as some programs show it (`subject_key_id`), for a plain request. */
  keyId?: string;
  differs?: boolean;
  answer?: { files: string[]; savedIn: string };
  /** What the person should know about the files here. The program says nothing. */
  hint?: string;
}

/* ---- the limits of a plain request ---- */

/** "*.lab.example.org" and "Lab.Example.org" mean "lab.example.org": a name covers every name that ends in it. */
export const namesOf = (typed: string): string[] => [
  ...new Set(
    typed
      .split(/[\s,;]+/)
      .map((name) => name.toLowerCase().replace(/^\*?\./, ''))
      .filter(Boolean),
  ),
];

const LABEL = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';
const NAME = new RegExp(`^${LABEL}(?:\\.${LABEL})+$`);
/** Four numbers with dots, or anything with a colon or a range: an address of a machine, and not a name. */
const ADDRESS = /^\d+(?:\.\d+){3}(?:\/\d+)?$|:/;

export interface LimitsProblem {
  names?: 'empty' | 'address' | 'signs';
  use?: 'empty' | 'differs';
}
/** What is wrong with the limits. A request that asks for another use than the person chose is refused (record 0024, rule 6). */
export function limitsProblem(names: string[], use: Use | undefined, asks?: Use): LimitsProblem | undefined {
  const problem: LimitsProblem = {
    names: !names.length ? 'empty' : names.some((name) => ADDRESS.test(name)) ? 'address' : names.every((name) => name.length <= 253 && NAME.test(name)) ? undefined : 'signs',
    use: !use ? 'empty' : asks && asks !== use ? 'differs' : undefined,
  };
  return problem.names || problem.use ? problem : undefined;
}
