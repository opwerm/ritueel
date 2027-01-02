// Area "changes": what can happen to keys and cards that exist. The sheet of a key and of a card, lost or stolen, one more
// day-to-day card, renew, a new key in the same or in another place, the day and the end of an old key, keys that were made
// before, practise, files and settings.
import type { Limits } from './sign';
import type { Ask, LinkName, PinWanted, Place, StepBase, Thing, Way } from './types';

/* ---- the goals ---- */

/** In the cloud: the same account as the old key, or another one. */
export type Account = 'same' | 'other';

/** What the person wants to change. `key` is the id of a key (KeyFacts), `card` is the id of a card. */
export type ChangesWant =
  | { goal: 'lost-card'; card: string }
  /** A root card: its main key, its root key, or both. */
  | { goal: 'lost-root'; card: string }
  | { goal: 'card-up'; card: string }
  | { goal: 'add-card'; key: string }
  | { goal: 'renew'; key: string }
  /** `card`: for a certificate root, the root card of the key that is replaced or that ends. */
  | { goal: 'replace'; key: string; place: Place; account?: Account; card?: string }
  | { goal: 'end'; key: string; card?: string }
  /** `card`: for a certificate root, the root card of the key whose end stopped half way. Only then a root key ends here. */
  | { goal: 'stolen'; key: string; card?: string }
  /** A signing key in AWS KMS for the software key `key`: or, when it is there, what the release workflow needs. */
  | { goal: 'signing-key'; key: string }
  /** The public key takes and ends the day-to-day keys as the person said on the Publish page `key`. */
  | { goal: 'found-keys'; key: string }
  /** The root `key` signs an intermediate. `service`: one that has a certificate already, and gets a new one. */
  | { goal: 'sign'; key: string; service?: string }
  | { goal: 'practise'; way: Way };

/** The plan of a ChangesWant. The program writes these words, because they name keys, cards and owners. */
export interface ChangesPreview {
  /** What is true afterwards. */
  lead: string;
  /** What the person must know before the start. */
  warn?: string;
  /** What of this the program cannot do yet. */
  notBuilt?: string;
  /** For a new key: what the person will have, and what stays for now. */
  result?: {
    have: { thing: Thing; text: string }[];
    stays: { thing: Thing; text: string }[];
    /** How many new cards it takes. */
    cards?: string;
    also: string[];
    /** The risk of the chosen place, said once, here. */
    risk?: string;
  };
  rows: { title: string; does: string }[];
  /** "Have ready". */
  ready: string;
  /** "Who must do something". The owner is named when there are several. */
  who: { owner?: string; text: string }[];
  guide?: LinkName;
  /** False when the goal can be read and not be started. `why` says it in one sentence. */
  canStart: boolean;
  why?: string;
  /** Set when a question comes before the start: the passphrase that opens what ritueel keeps. */
  ask?: Ask;
}

/* ---- the steps ---- */

/**
 * The steps with touches. The first three end keys: they ask for a typed name, and `sure` of the step says what ends. What
 * `about` of the step holds, stands beside each.
 */
export type ChangesRun =
  /** All keys of a day-to-day card. */
  | 'end-day-keys'
  /** Day-to-day keys that the person named are added and ended. */
  | 'change-keys'
  /** One key on a lost root card. about: the key, for example "your published main key". */
  | 'end-card-key'
  /** An old key. about: the word for it, for example "main key". */
  | 'end-old-key'
  | 'new-main-keys'
  | 'old-key-signs'
  /** The keys of a day-to-day card. about: a sentence that says who signs, when that is not plain. */
  | 'day-keys-below'
  /** The keys of a new root card. about: what it gets. */
  | 'root-card-keys'
  /** A main key signs for signing keys. about: their names. */
  | 'sign-below'
  /** The yearly renewal, of a GPG key and of a certificate root. about: the new last day. */
  | 'renew-dates'
  | 'renew-root'
  /** One more root key on a new card, and the end of a root key in good order. */
  | 'add-root-key'
  | 'end-root-key';

export type ChangesStep = StepBase &
  (
    | /** After the keys of a lost day-to-day card ended: a new card now, or not now. `here`: the root card that is plugged in. */
    { kind: 'new-card-now'; card: string; here?: string }
    /** One root card goes back. `apartFrom` is the other card of the pair. */
    | { kind: 'card-back'; card: string; apartFrom?: string; useNotSaved?: string }
    /** A key on a lost root card is ended: choose the folder with the files that can end it. `sure`: what ends for ever. */
    | { kind: 'end-key'; card: string; sure: string[] }
    /** The last day on which the root key on `card` signs beside the new one, or with `gpg` the old main key of a GPG key. */
    | { kind: 'overlap-day'; card: string; gpg?: boolean }
    /** Cards that hold no valid key any more. */
    | { kind: 'old-cards'; cards: string[] }
    /** ritueel does this by itself with a key that is no card. `working` and `ready` stand beside the drawing. */
    | { kind: 'by-itself'; thing: Thing; lead: string; done: string; after: string; working: string; ready: string }
  );

export type ChangesAct =
  | { do: 'change'; want: ChangesWant }
  /** The answer to "new-card-now". */
  | { do: 'card-now'; now: boolean }
  | { do: 'card-is-back'; placed: boolean }
  | { do: 'end-choose' }
  | { do: 'cards-marked' }
  /** The day on which an old key ends. */
  | { do: 'end-day'; key: string; day: Day }
  /** The answer to "overlap-day". */
  | { do: 'overlap-day'; day: Day }
  /** The person says that the login key of this card is on the servers. ritueel cannot see it. */
  | { do: 'card-told'; card: string; told: boolean }
  /** The person says that the login key of a lost card is off GitHub and off their servers. `card` is its name. */
  | { do: 'login-off'; card: string }
  | { do: 'open-folder' }
  | { do: 'open-keys' }
  // "Take this folder off the list": look at it, and then ask for the yes on the question page.
  | { do: 'folder-off-look'; path: string }
  | { do: 'folder-off'; path: string };

/** `owner` is set when there are several. */
export type ChangesLeft =
  /** An old key has no day yet. */
  | { kind: 'old-key-day'; key: string; way: Way; names: string[]; brought: boolean; owner?: string }
  /** The day to end an old key is here. `past`: it was an earlier day. */
  | { kind: 'old-key-due'; key: string; way: Way; names: string[]; brought: boolean; day: string; past: boolean; owner?: string }
  | { kind: 'no-day-card'; key: string }
  /** A day-to-day card is lost. Its login key stays on GitHub and on servers until a person takes it off. */
  | { kind: 'old-login'; card: string }
  /** A key was ended, and its files are not published yet. `key`: a GPG key or a certificate root. `publish`: the id of the Publish page of a GPG key. */
  | { kind: 'publish-ended'; key: 'gpg' | 'root'; publish?: string }
  /** The end of the main keys that a new pair replaced: the card of the old published key, the labels of that key and of its standby, and the last day of the overlap. */
  | { kind: 'end-replaced'; card: string; key: string; name?: string; day: string }
  | { kind: 'card-behind'; card: string; name: string; lacks: string; owner?: string }
  /** The end of a key stopped half way. `why`: the page that finishes it, of the card (`lost`) or of the key (`end`, `stolen`). `elsewhere`:
   *  this window cannot finish it. `key`: the id of the key. `card`: the name of its card, and `on` the id of that card. `either`: the files do
   *  not say why the key ends. Then `why` is the page for a key that is lost or stolen, and the page `end` of the key is the other one. */
  | { kind: 'end-stopped'; why: 'lost' | 'end' | 'stolen' | 'elsewhere'; key?: string; card?: string; on?: string; either?: boolean; owner?: string }
  /** The certificate of a service ends in the next weeks. */
  | { kind: 'service-soon'; key: string; name: string; until: string; owner?: string };

/** The yes that ends a key: the PINs of the cards that sign, and a typed name. Nothing is signed before both are right. */
export type ChangesAsk = { kind: 'end'; pins: PinWanted[]; name: string };

/* ---- what the sheets show ---- */

/** A day in the calendar. The month counts from 1. */
export interface Day {
  year: number;
  month: number;
  day: number;
}

/** Why a card holds no valid key: it was lost, or the main key that signed for its keys ended. */
export interface Gone {
  why: 'lost' | 'main-key';
  day: string;
}

/** The facts of one key. A screen writes the sentences around them. */
export interface KeyFacts {
  /** The owner and the tile of "Your keys", as they stand in the address: "me/main". */
  id: string;
  /** A main or root key, the one before it, the GPG key from before ritueel, a day-to-day card, a signing key, a service. */
  kind: 'top' | 'old' | 'brought' | 'day' | 'sign' | 'service';
  way: Way;
  place: Place;
  /** The name of the owner, when ritueel keeps keys of several owners. */
  owner?: string;
  /** The name of the root or of the project. Empty for a person's GPG key. */
  title: string;
  /** The address that signs, for a project. */
  address?: string;
  /** The names of the cards or of the key, the published one first. */
  names: string[];
  things: Thing[];
  until: string;
  renewBy: string;
  fingerprints: { name: string; text: string }[];
  /** Root cards that are not in their places. */
  out: string[];
  /** Each root card of this key: its id, and which other keys it holds. */
  cards: { id: string; name: string; others: string[] }[];
  /** A certificate root: where the person saved the root certificate file, when ritueel knows it. */
  savedIn?: string;
  /** A main key: the old key that is still valid. */
  old?: { names: string[] };
  /** An old key: the day on which it ends, when the person chose one. */
  end?: { day: Day; text: string; due: boolean };
  /** True when this program cannot change that day. */
  fixedDay?: boolean;
  /** A day-to-day card whose keys ended. */
  gone?: Gone;
  /** A day-to-day card whose keys belong to the old main key. */
  under?: boolean;
  /** A main key without an old one: where a new one can be made. The first ones are the same kind of place as today. */
  places: { place: Place; account?: Account; thing: Thing }[];
  /** The intermediate of a service. */
  service?: ServiceFacts;
  /** A certificate root in AWS KMS: where its key is. This stands on the person's own screen only. */
  /** Of a signing key in AWS KMS it also says its name, its ARN and the role that signs with it. */
  cloud?: { account: string; region: string; replicaRegion: string; name?: string; key?: string; signingRole?: string };
}

/** What ritueel knows about an intermediate. */
export interface ServiceFacts {
  /** The program that holds it. */
  program: string;
  /** Set after a plain request: ritueel cannot check where the key lives, so `place` says nothing. The person set these limits. */
  plain?: Limits;
  /** The key is in the cloud account of the root. */
  shared: boolean;
  /** The certificate ends in the next weeks. */
  soon: boolean;
}

/** The facts of one card. */
export interface CardFacts {
  id: string;
  /** Each key on the card, with the id of its sheet. */
  keys: { id: string; text: string }[];
  /** The owners of these keys, when there are several. */
  owners: string[];
  gone?: Gone;
  under?: boolean;
  /** What the PIN of the card is, while the card holds a key. */
  pin?: Pick<PinWanted, 'which' | 'shortest' | 'longest'>;
  /** Which key the card lacks since the last renewal. */
  lacks?: string;
  /** What a loss would take: how many keys end, and the new cards in one sentence. Not set when the card cannot be reported as lost. */
  lost?: { keys: number; cards: string; root?: boolean };
  /** A day-to-day card that is in use: the day on which the person said that its login key is on the servers, or empty. */
  told?: string;
}

export interface ChangesView {
  today: Day;
  todayText: string;
  keys: KeyFacts[];
  cards: CardFacts[];
  /** The name of the next day-to-day card, for its drawing. */
  nextDay: Thing;
  /** The folders of the list. `off`: it can be taken off the list from here. */
  folders: { owner: string; path: string; off?: boolean }[];
  /** The folder that "Take this folder off the list" is about: the words before the yes, why it cannot go, and what follows. */
  off?: { owner: string; path: string; lines: string[]; why?: string; done?: string[] };
  /** Where the list of owners, the names of the cards and the settings are. */
  settings: string;
  backups: string[];
  done: { day: string; text: string }[];
  /** "Use my keys on another computer": the chosen folder, and what ritueel found in it. */
  found?: { folder: string; owner: string; keys: string; place: Place; until: string; days?: string[] };
  /** Why the folder that was chosen last is not taken. */
  refused?: string;
}
