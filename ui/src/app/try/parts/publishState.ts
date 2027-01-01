// What the made-up key servers and GitHub have of each public key, and the step that sends it. The parts "first" and "changes"
// read it, so this file imports no other part.
import type { Has, Published, PublishFacts, Sends } from '../../engine/publish';
import { list } from '../../lib/words';
import type { MadeStep, World } from '../world';

/** What one place has. */
export interface At {
  has: Has;
  lines: string[];
  read?: boolean;
  says?: string;
}

export interface MadeServer {
  name: string;
  /** It is not one of the built-in list. */
  added: boolean;
  /** It mails each address in the key, and shows the address after a click only. */
  mails?: boolean;
  /** It gives no answer until ritueel asks again. */
  quiet?: boolean;
  /** It refuses the next send. */
  refuses?: boolean;
}

/** One public key: what each place has of it, and what the person did on its page. */
export interface SentKey {
  /** Others can find it: it was sent once, or it is on GitHub. */
  out: boolean;
  /** Published or changed in a plan, and its page was not opened since. */
  flag?: 'new' | 'changed';
  at: Record<string, At>;
  gpg: At;
  login: At;
  /** The key ID of the entry on GitHub that must go first. */
  remove?: string;
  /** The cards whose login keys must go there. */
  removeLogin?: string;
  /** Servers without a tick. */
  off: string[];
  /** The person clicked the link in the mail of a server. */
  clicked: boolean;
  adopted?: boolean;
  again?: boolean;
  notAdded?: PublishFacts['notAdded'];
  /** The person asked for older copies, and what they said about the keys that were found, by key. */
  older?: { made: Record<string, boolean>; why: Record<string, 'unused' | 'lost'> };
  took?: PublishFacts['took'];
  sent?: PublishFacts['sent'];
}

const BUILT_IN: MadeServer[] = [
  { name: 'keys.openpgp.org', added: false, mails: true },
  { name: 'keyserver.ubuntu.com', added: false },
];
const newest = (): At => ({ has: 'ok', lines: [] });
export const absent = (): At => ({ has: 'none', lines: [] });

export interface PublishWorld {
  /** One list for this computer. */
  servers: MadeServer[];
  /** By the id of the key: "me/main". A key without an entry is published, and every built-in server has it. */
  keys: Record<string, SentKey>;
  /** The name on GitHub, by owner. */
  github: Record<string, { name: string; unused: boolean }>;
}
export const freshPublish = (): PublishWorld => ({ servers: BUILT_IN.map((s) => ({ ...s })), keys: {}, github: {} });

/** A server that a person adds. What it does is in its name, so that a visitor can meet each answer. */
export const madeServer = (name: string): MadeServer => ({ ...(BUILT_IN.find((s) => s.name === name) ?? { name, added: true }), refuses: name === 'pgp.example.org' || undefined });

export const sentOf = (world: World, id: string): SentKey =>
  world.areas.publish.keys[id] ?? { out: true, at: {}, gpg: newest(), login: newest(), off: [], clicked: true };
export const setSent = (world: World, id: string, change: Partial<SentKey>): void => {
  world.areas.publish.keys[id] = { ...sentOf(world, id), ...change };
};

export const atServer = (sent: SentKey, { name, added, quiet }: MadeServer): At => (quiet ? { has: 'silent', lines: [] } : (sent.at[name] ?? (added ? absent() : newest())));
/** A place that lacks something that can be sent there. */
export const lacks = ({ has }: At): boolean => has === 'none' || has === 'old' || has === 'refused';
export const isOut = (world: World, id: string): boolean => sentOf(world, id).out;

const TITLES: Record<Published, (names: string[]) => string> = {
  first: () => 'Publish your new keys',
  'new-main': () => 'Publish your new main key',
  'new-day': ([name = '']) => `Publish the keys of ${name}`,
  'lost-card': () => 'Publish what changed',
  changed: () => 'Publish what changed',
  'found-keys': () => 'Publish what changed',
};
export const publishStep = (sends: Sends, part = 0): MadeStep => ({
  step: { kind: 'publish', part, title: TITLES[sends.which](sends.names), needs: 'your yes. This cannot be taken back', ...sends },
});

/** Before the send of a plan: each place misses what the plan changed. Nothing is sent here. */
export function prepare(world: World, { id, which, main: signer, names, adopted, lost }: Sends, keyId: string): void {
  const was = sentOf(world, id);
  const { servers } = world.areas.publish;
  const page = { off: [], again: undefined, notAdded: undefined, took: undefined, sent: undefined };
  if (which === 'first' || which === 'new-main') {
    setSent(world, id, { ...page, out: false, flag: 'new', at: Object.fromEntries(servers.map((s) => [s.name, absent()])), gpg: absent(), login: absent(), remove: undefined, removeLogin: undefined, clicked: false, adopted });
    return;
  }
  // What the person decided about found keys: each is named as it is, not as the keys of a card.
  const found = which === 'found-keys';
  const days = lost ? lost.days : found ? [] : names;
  const ended = lost?.ended ?? [];
  // A standby key is not sent: a place misses it only when it took over.
  const main = lost ? [`Ended: the main key of ${lost.card}`, ...(lost.took ? [`New here: the main key of ${signer}`] : [])] : found ? names.map((name) => `Changed here: ${name}`) : [];
  const keys = [...main, ...ended.map((name) => `Ended: the keys of ${name}`), ...days.map((name) => `New here: the keys of ${name}`)];
  const login = [...ended.map((name) => `Ended: the login key of ${name}`), ...days.map((name) => `New here: the login key of ${name}`)];
  // A place that has no copy still has none. One that was behind already misses both changes.
  const behind = (at: At, lines: string[]): At => (at.has === 'none' || !lines.length ? at : { has: 'old', lines: [...at.lines, ...lines.filter((line) => !at.lines.includes(line))] });
  setSent(world, id, {
    ...page,
    flag: 'changed',
    at: Object.fromEntries(servers.map((s) => [s.name, behind(atServer(was, { ...s, quiet: false }), keys)])),
    gpg: behind(was.gpg, keys),
    login: behind(was.login, login),
    remove: was.remove ?? keyId,
    removeLogin: list([...(was.removeLogin ? [was.removeLogin] : []), ...ended]) || undefined,
  });
}
