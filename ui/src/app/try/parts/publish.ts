// The made-up engine of the area "publish": the Publish page of every public key, in a plan and on its own. Nothing is sent and
// nothing is copied: the servers and GitHub are made up too (publishState.ts).
import { isGitHubName, isServerName, serverName, type NotAdded, type PublishAsk, type PublishFacts, type PublishLeft, type PublishServer, type PublishStep } from '../../engine/publish';
import type { Way } from '../../engine/types';
import { list } from '../../lib/words';
import type { Machine, TryPart } from '../part';
import { mayStart, type World } from '../world';
import { fingerprint, keysOf, note, now, several } from './changesKeys';
import { haveKeys, upTo } from './first';
import { atServer, lacks, madeServer, prepare, sentOf, setSent, type At, type MadeServer } from './publishState';
import { slug } from './soft';

export { freshPublish } from './publishState';

/* ---- which key ---- */

/** The step "Publish" that is open, for this key. */
function stepOf(world: World, id?: string): PublishStep | undefined {
  const { goal } = world;
  const step = goal?.open ? goal.steps[goal.at]?.step : undefined;
  return step?.kind === 'publish' && (id === undefined || step.id === id) ? step : undefined;
}

const ownerId = (id: string) => id.slice(0, id.indexOf('/'));
const idOf = (owner: string, way: Way) => `${owner}/${way === 'gpg' ? 'main' : `${way}-main`}`;
const keyOf = (world: World, id: string) => keysOf(world).find((key) => idOf(key.owner, key.way) === id);
/** Whether the keys of this owner can be acted on: no goal is open, and no stopped plan is about them. */
const free = (world: World, id: string) => mayStart(world, [ownerId(id)]);
/** Acts reach a key that has a page: the one of the open step, or every key that can be published and is free. */
const hasPage = (world: World, id: string) => !!stepOf(world, id) || (free(world, id) && id !== idOf(ownerId(id), 'root') && !!keyOf(world, id));

const keyId = (print: string) => print.split(' ').slice(-4).join(' ');
/** The key that others know now: before a plan with a lost card ends, it is still the old one. */
const known = (world: World, id: string, step?: PublishStep) => step?.main ?? keyOf(world, id)?.main[0] ?? '';

/* ---- what the page shows ---- */

function askOf(world: World, id: string, servers: PublishServer[]): PublishAsk | undefined {
  const ticked = servers.filter((s) => s.ticked);
  if (!ticked.length) return undefined;
  const step = stepOf(world, id);
  const which = step?.which ?? (ticked.every((s) => !s.lines.length) ? 'all' : 'changed');
  return { kind: 'send', id, which, names: step?.names ?? [], servers: ticked.map((s) => s.name) };
}

function serversOf(world: World, id: string): PublishServer[] {
  const sent = sentOf(world, id);
  return world.areas.publish.servers.map((server): PublishServer => {
    const { has, lines, read, says } = atServer(sent, server);
    return {
      name: server.name,
      which: has,
      lines,
      read,
      says,
      mails: (server.mails && !sent.clicked) || undefined,
      ticked: lacks({ has, lines }) ? !sent.off.includes(server.name) : undefined,
    };
  });
}

function factsOf(world: World, id: string, step?: PublishStep): PublishFacts {
  const key = keyOf(world, id);
  const sent = sentOf(world, id);
  const way = key?.way ?? world.goal?.way ?? 'gpg';
  const who = key?.title || key?.who || (way === 'software' ? world.areas.places.project?.name : world.person?.name) || '';
  const servers = serversOf(world, id);
  const { name = '', unused = false } = world.areas.publish.github[ownerId(id)] ?? {};
  const entry = ({ has, lines }: At, remove?: string) => ({ which: name ? has : 'ask', lines: name ? lines : [], remove: name && has === 'old' ? remove : undefined }) as const;
  const days = (key?.days.length ?? 0) > 0 || !!step?.names.some((one) => one.startsWith('day-'));
  return {
    id,
    way,
    owner: several(world) ? key?.who : undefined,
    fingerprint: fingerprint(known(world, id, step)),
    file: `${slug(who)}-public-key.asc`,
    looked: now(world),
    again: sent.again,
    servers,
    github: { name, unused, gpg: entry(sent.gpg, sent.remove), login: way === 'gpg' && days ? entry(sent.login, sent.removeLogin) : undefined },
    older: !!key?.brought || !!sent.adopted,
    backups: [...world.places],
    notAdded: sent.notAdded,
    took: sent.took,
    sent: sent.sent,
    ask: askOf(world, id, servers),
  };
}

/* ---- what is left to do ---- */

function leftOf(world: World, id: string): Pick<PublishLeft, 'why' | 'server'> | undefined {
  const sent = sentOf(world, id);
  const servers = serversOf(world, id);
  const at = (which: PublishServer['which']) => servers.find((s) => s.which === which)?.name;
  const { name, unused } = world.areas.publish.github[ownerId(id)] ?? {};
  const mail = at('mail');
  const silent = at('silent');
  if (!sent.out) return { why: 'nowhere' };
  if (servers.some((s) => s.ticked !== undefined)) return { why: 'servers' };
  if (silent) return { why: 'silent', server: silent };
  if (sent.flag) return { why: sent.flag };
  if (name && !unused && (lacks(sent.gpg) || lacks(sent.login))) return { why: 'github' };
  return mail ? { why: 'mail', server: mail } : undefined;
}

/* ---- what the person does ---- */

/** Changes the page of a key, when it is on the screen. */
function change(m: Machine, id: string, what: (world: World) => void): void {
  if (!hasPage(m.world, id)) return;
  what(m.world);
  m.changed();
}
const serverOf = (world: World, name: string): MadeServer | undefined => world.areas.publish.servers.find((s) => s.name === name);

function notAdded(world: World, name: string): NotAdded | undefined {
  if (!isServerName(name)) return 'form';
  if (serverOf(world, name)) return 'there';
  if (name.startsWith('down.')) return 'silent';
  return name.startsWith('www.') ? 'other' : undefined;
}

/** One more look at a place. A server that gave no answer gives one now, and what the person says to have done is there. */
function lookAt(world: World, id: string, place?: string): void {
  const sent = sentOf(world, id);
  const newest: At = { has: 'ok', lines: [] };
  if (place === undefined) {
    for (const server of world.areas.publish.servers) server.quiet = undefined;
    return setSent(world, id, { again: true });
  }
  if (place === 'github') return setSent(world, id, { gpg: newest, remove: undefined, out: true });
  if (place === 'github-login') return setSent(world, id, { login: newest, removeLogin: undefined });
  const server = serverOf(world, place);
  if (server) server.quiet = undefined;
  if (sent.at[place]?.has === 'mail') setSent(world, id, { clicked: true, at: { ...sent.at, [place]: { ...newest, read: true } } });
}

/** Each named server gets the key, and ritueel reads it back. */
function send(world: World, { id, servers }: PublishAsk): string[] {
  const sent = sentOf(world, id);
  const at = { ...sent.at };
  const refused: string[] = [];
  for (const name of servers) {
    const server = serverOf(world, name);
    if (!server) continue;
    if (server.refuses) {
      server.refuses = undefined;
      refused.push(name);
      at[name] = { ...atServer(sent, server), has: 'refused', says: 'too many requests, try later' };
    } else at[name] = { has: server.mails && !sent.clicked ? 'mail' : 'ok', lines: [], read: true };
  }
  const to = servers.filter((name) => !refused.includes(name));
  // What a server refused has no tick any more. The person can put it back.
  setSent(world, id, { at, sent: { to, refused }, out: sent.out || to.length > 0, off: [...sent.off, ...refused] });
  const who = several(world) ? ` of ${keyOf(world, id)?.who ?? ''}` : '';
  if (to.length) note(world, `Public key${who} sent to ${list(to)}.`);
  return to;
}

const same = (a: PublishAsk, b: PublishAsk) => a.id === b.id && a.servers.join() === b.servers.join();

export const publish: TryPart = {
  enter: {
    publish: ({ world }, { step }) => {
      if (step.kind === 'publish') prepare(world, step, keyId(fingerprint(known(world, step.id))));
      return { phase: 'form' };
    },
  },
  acts: {
    'publish-open': (m, { id }) => {
      if (!stepOf(m.world)) change(m, id, (world) => setSent(world, id, { flag: undefined, off: [], again: undefined, notAdded: undefined, took: undefined, sent: undefined }));
    },
    'publish-look': (m, { id, at }) => change(m, id, (world) => lookAt(world, id, at)),
    'publish-tick': (m, { id, server, on }) =>
      change(m, id, (world) => {
        const others = sentOf(world, id).off.filter((name) => name !== server);
        setSent(world, id, { off: on ? others : [...others, server] });
      }),
    'publish-add': (m, { id, address }) =>
      change(m, id, (world) => {
        const name = serverName(address);
        const why = notAdded(world, name);
        if (!why) world.areas.publish.servers.push(madeServer(name));
        const { off } = sentOf(world, id);
        setSent(world, id, { notAdded: why && { name, why }, off: why ? off : off.filter((one) => one !== name) });
      }),
    'publish-off': (m, { id, server }) =>
      change(m, id, (world) => {
        world.areas.publish.servers = world.areas.publish.servers.filter((s) => s.name !== server);
      }),
    'publish-take': (m, { id, kind }) => change(m, id, (world) => setSent(world, id, { took: { kind } })),
    'publish-github': (m, { id, name }) =>
      change(m, id, (world) => {
        if (!name || isGitHubName(name)) world.areas.publish.github[ownerId(id)] = { name, unused: false };
      }),
    'publish-github-use': (m, { id, used }) =>
      change(m, id, (world) => {
        world.areas.publish.github[ownerId(id)] = { name: '', unused: !used };
      }),
    'publish-next': (m) => {
      const step = stepOf(m.world);
      if (step && (m.world.goal?.now.phase === 'done' || !askOf(m.world, step.id, serversOf(m.world, step.id)))) m.next();
    },
  },
  answers: {
    send: (m, ask, fields) => {
      const { world } = m;
      // A question that is not on the screen any more is not answered: the ticks can have changed.
      const current = hasPage(world, ask.id) ? askOf(world, ask.id, serversOf(world, ask.id)) : undefined;
      if (!current || !same(ask, current)) return [];
      if (!fields.yes) return [{ field: 'yes', why: 'empty' }];
      const to = send(world, current);
      // In a plan the page stays, to take the public key. "Go on" leaves it.
      if (to.length && stepOf(world)) m.show({ phase: 'done' });
      else m.changed();
      return [];
    },
  },
  look: (world, view) => {
    const step = stepOf(world);
    if (step) return { ...view, publish: [factsOf(world, step.id, step)] };
    // Beside a plan that is stopped the pages can still be read.
    if (world.goal?.open) return view;
    const ids = keysOf(world).filter((key) => key.way !== 'root').map((key) => idOf(key.owner, key.way));
    return ids.length ? { ...view, publish: ids.map((id) => factsOf(world, id)) } : view;
  },
  left: (world) => {
    if (world.goal?.open) return [];
    const many = several(world);
    return keysOf(world).flatMap((key): PublishLeft[] => {
      const id = idOf(key.owner, key.way);
      if (!free(world, id)) return [];
      const why = key.way === 'root' ? undefined : leftOf(world, id);
      return why ? [{ kind: 'publish', key: id, owner: many ? key.who : undefined, ...why }] : [];
    });
  },
  jumps: [
    { id: 'publish', title: 'GPG, root cards: publish the new keys', set: (m) => m.start(upTo(m,({ step }) => step.kind === 'publish')) },
    {
      id: 'publish-behind',
      title: 'Your keys: a key server does not have your newest key',
      set: ({ world }) => {
        haveKeys(world, true);
        const old = (lines: string[]): At => ({ has: 'old', lines });
        world.areas.publish.github.me = { name: 'example-person', unused: false };
        setSent(world, 'me/main', { at: { 'keyserver.ubuntu.com': old(['New here: the keys of day-a']) }, login: old(['New here: the login key of day-a']) });
      },
    },
    {
      id: 'publish-trouble',
      title: 'Your keys: a server gives no answer, and one refuses',
      set: ({ world }) => {
        haveKeys(world, true);
        world.areas.publish.servers.push({ ...madeServer('keys.example.net'), quiet: true }, madeServer('pgp.example.org'));
      },
    },
  ],
};
