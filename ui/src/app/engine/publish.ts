// Area "publish": the one Publish page of a public key, as a step of a plan and on its own ("publish/<owner>/<tile>"). It has
// the public key to save and to copy, the key servers with their ticks, GitHub by hand, and the one yes that names every
// server before a send.
import type { StepBase, Way } from './types';

/** What the plan changed: the first keys, a new main key beside the old one, one more day-to-day card, a lost root card. */
export type Published = 'first' | 'new-main' | 'new-day' | 'lost-card' | 'changed' | 'found-keys';

/** What a step sends. The screens write the sentences around it. */
export interface Sends {
  /** The id of the key, as in KeyFacts: "me/main". The View has its facts in `publish`. */
  id: string;
  which: Published;
  /** What holds the main key that others know after this step. */
  main: string;
  /** Each public key that is sent, the main key first when it is new. */
  names: string[];
  /** The key from before this one says in public that the new keys are yours. */
  oldSigns?: boolean;
  /** The day-to-day card whose keys the plan ended. */
  gone?: string;
  /** The old GPG key became this main key. */
  adopted?: boolean;
  /** `standby`: the new card. `took`: the other card holds the published main key now, and signed for the new `days`. */
  lost?: { card: string; standby: string; took: boolean; ended: string[]; days: string[]; owner?: string };
}

export type PublishStep = StepBase & { kind: 'publish' } & Sends;
export type PublishRun = never;

/**
 * What a place has of the public key.
 *  - ok: the newest key. - none: no copy. - old: an older copy, and its lines say what differs.
 *  - mail: it was sent, and the person has to click the link in a mail. - refused: it did not take what was sent.
 *  - silent: no answer, which is never "not there". - ask: GitHub, while ritueel does not know the name of the person.
 *  - looking: ritueel is asking now. - unread: an answer that could not be read. - more: its copy has something yours lacks.
 */
export type Has = 'ok' | 'none' | 'old' | 'mail' | 'silent' | 'refused' | 'ask' | 'looking' | 'unread' | 'more';

export interface PublishServer {
  name: string;
  which: Has;
  lines: string[];
  /** Whether the yes sends there. Undefined when there is nothing to send, or when it cannot be known. */
  ticked?: boolean;
  /** It mails each address in the key after the first send. */
  mails?: boolean;
  /** ritueel sent the key and read it back. */
  read?: boolean;
  /** Its own words when it refused. */
  says?: string;
  /** What it has of a standby key, which ritueel does not send. Undefined when it has none, as it should be. */
  standby?: string[];
}

export interface GitHubEntry {
  which: Has;
  lines: string[];
  /** The entry that has to be deleted there first: its key ID, or for a login key the name of its card. */
  remove?: string;
  /** As in PublishServer. */
  standby?: string[];
}

/** Why an address is not added: its form, it is on the list already, no answer, or an answer that is not from a key server. */
export type NotAdded = 'form' | 'there' | 'silent' | 'other';
export type Took = 'file' | 'key' | 'fingerprint' | 'login-key';

/** Where a day-to-day key that was found belongs. */
export type FoundIn = 'on-a-card' | 'place-unknown' | 'only-on-github' | 'ended';

/** One day-to-day key in the older copies, and what the person said about it. */
export interface FoundKey {
  /** Its fingerprint. */
  key: string;
  /** For example "the keys of day-a" or "a key to sign". */
  name: string;
  which: FoundIn;
  /** The servers, and GitHub, that show it. */
  places: string[];
  ends?: string;
  /** Your own copy has it. */
  own: boolean;
  /** For a key that your copy does not have: whether you made it. Undefined while you did not say. */
  made?: boolean;
  /** "unused": you do not use it any more. "lost": it is lost or stolen. Undefined while you did not say. */
  why?: 'unused' | 'lost';
}

/** "Look for older copies": who is asked, and after the person asked, what was found. */
export interface Older {
  /** The servers that are asked. They are named before they are asked. */
  asks: string[];
  found?: {
    /** Servers that gave no answer: what they have is not known. */
    silent: string[];
    keys: FoundKey[];
  };
}

/** Everything that the page of one public key shows. */
export interface PublishFacts {
  id: string;
  way: Way;
  /** Set when this computer has keys of more than one owner. */
  owner?: string;
  fingerprint: string;
  /** The name of the public key file. */
  file: string;
  /** The day on which ritueel asked the servers, and whether the person asked for one more look on this page. */
  looked: string;
  again?: boolean;
  /** The list of this computer, for every owner. */
  servers: PublishServer[];
  /** `login` is there when a day-to-day card has a login key. */
  github: { name: string; unused: boolean; gpg: GitHubEntry; login?: GitHubEntry };
  /** There for a key that the person had before ritueel, or that such a key signed for: copies can be on servers that ritueel never used. */
  older?: Older;
  /** The two places where ritueel saved files. */
  backups: string[];
  notAdded?: { name: string; why: NotAdded };
  /** What was saved or copied last. */
  took?: { kind: Took };
  /** The last send, on this visit. */
  sent?: { to: string[]; refused: string[]; notShown?: string[]; unsure?: string[] };
  /** The yes to a send. Undefined when no server has a tick. */
  ask?: PublishAsk;
  /** Why there is no yes now, in the words of the program. */
  noYes?: string;
  /** True while the person practises: nothing is published then. */
  practice?: boolean;
  /** Nothing can be copied here: the window of the program has no right to the clipboard. */
  noCopy?: boolean;
  /** True while ritueel sends the key: the page takes only saving and copying then. */
  sending?: boolean;
}

export type PublishAct =
  /** The page of a key is opened. */
  | { do: 'publish-open'; id: string }
  /** ritueel looks again: everywhere, or at one server, at "github" or at "github-login". */
  | { do: 'publish-look'; id: string; at?: string }
  | { do: 'publish-tick'; id: string; server: string; on: boolean }
  | { do: 'publish-add'; id: string; address: string }
  | { do: 'publish-off'; id: string; server: string }
  | { do: 'publish-take'; id: string; kind: Took }
  /** ritueel asks for older copies, at the servers of `older.asks` and, when the person gave a name, on GitHub. */
  | { do: 'publish-older'; id: string }
  /** Whether the person made a key that their own copy lacks. */
  | { do: 'publish-made'; id: string; key: string; made: boolean }
  /** What the person says about one key that is still valid. An empty `why` takes it back. */
  | { do: 'publish-say'; id: string; key: string; why: '' | 'unused' | 'lost' }
  /** The name of the person on GitHub. An empty name forgets it. */
  | { do: 'publish-github'; id: string; name: string }
  | { do: 'publish-github-use'; id: string; used: boolean }
  /** Go on in a plan, after a send or without one. */
  | { do: 'publish-next' };

/** The one yes before a send. It names every server. `which` and `names` say what is sent. */
export type PublishAsk = { kind: 'send'; id: string; which: Published | 'all' | 'changed'; names: string[]; servers: string[] };

/** The public key of `key` needs a look, and why. */
export interface PublishLeft {
  kind: 'publish';
  key: string;
  why: 'new' | 'changed' | 'servers' | 'silent' | 'nowhere' | 'github' | 'mail';
  owner?: string;
  /** The server, for "silent" and "mail". */
  server?: string;
}

/** The name of a server, from what a person typed or pasted. */
export const serverName = (typed: string): string =>
  typed
    .trim()
    .toLowerCase()
    .replace(/^[a-z]+:\/+/, '')
    .replace(/\/+$/, '');
/** A name with a dot in it. Not a number address, a port or a path. */
export const isServerName = (name: string): boolean =>
  name.length <= 253 && /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(name) && !/^[0-9.]+$/.test(name);
export const isGitHubName = (name: string): boolean => name.length <= 39 && /^[A-Za-z0-9]+(-[A-Za-z0-9]+)*$/.test(name);
