import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { at, begin, cardId, doChange, goThrough } from '../../areas/changes/testkit';
import { doPlaceStep, SOFTWARE } from '../../areas/places/testkit';
import { isGitHubName, isServerName, serverName, type PublishFacts } from '../../engine/publish';
import { goTo, person, SECRETS, TYPED, WANT, type Person } from '../testkit';

// The made-up engine of the Publish page: what each server has, what the ticks and the yes do, and that nothing is sent
// without the yes.

const wait = (milliseconds: number) => vi.advanceTimersByTime(milliseconds);
beforeEach(() => void vi.useFakeTimers());
afterEach(() => void vi.useRealTimers());

const MAIN = 'me/main';
const facts = (me: Person, id = MAIN): PublishFacts => {
  const one = me.engine.view().publish?.find((p) => p.id === id);
  if (!one) throw new Error(`the View has nothing about ${id}`);
  return one;
};
const states = (me: Person, id = MAIN) => Object.fromEntries(facts(me, id).servers.map((s) => [s.name, s.which]));
const ticks = (me: Person) => facts(me).servers.filter((s) => s.ticked).map((s) => s.name);
const send = (me: Person, fields: Record<string, string> = { yes: 'on' }) => {
  const { ask } = facts(me);
  if (!ask) throw new Error('nothing is asked');
  return me.answer(ask, fields);
};
/** Goes on in a change until the step with this title is the step of now. */
const goToChange = (me: Person, title: string) => {
  for (let i = 0; i < 30 && me.title() !== title; i++) if (!doChange(me, wait)) break;
  expect(me.title()).toBe(title);
};
const publishLines = (me: Person) => me.engine.view().left.filter((l) => l.kind === 'publish');

describe('the step of the first plan', () => {
  let me: Person;
  beforeEach(() => {
    me = person();
    void me.engine.act({ do: 'start', want: WANT });
    goTo(me, 'Publish your new keys', wait);
  });

  it('has every server without the key, and one yes that names them all and no standby key', () => {
    expect(states(me)).toEqual({ 'keys.openpgp.org': 'none', 'keyserver.ubuntu.com': 'none' });
    expect(facts(me).ask).toEqual({ kind: 'send', id: MAIN, which: 'first', names: ['root-a', 'day-a'], servers: ['keys.openpgp.org', 'keyserver.ubuntu.com'] });
  });

  it('sends nothing without the yes', () => {
    expect(send(me, {})).toEqual([{ field: 'yes', why: 'empty' }]);
    expect(me.title()).toBe('Publish your new keys');
    expect(states(me)).toEqual({ 'keys.openpgp.org': 'none', 'keyserver.ubuntu.com': 'none' });
    expect(facts(me).sent).toBeUndefined();
  });

  it('sends to the ticked servers only, reads the key back, and stays to give it out', () => {
    void me.engine.act({ do: 'publish-tick', id: MAIN, server: 'keyserver.ubuntu.com', on: false });
    const before = facts(me).ask;
    expect(before?.servers).toEqual(['keys.openpgp.org']);
    expect(send(me)).toEqual([]);
    expect(me.goal().now.phase).toBe('done');
    expect(states(me)).toEqual({ 'keys.openpgp.org': 'mail', 'keyserver.ubuntu.com': 'none' });
    expect(facts(me).sent).toEqual({ to: ['keys.openpgp.org'], refused: [] });
    void me.engine.act({ do: 'publish-next' });
    expect(me.title()).toBe('Use day-a on this computer');
  });

  it('does not take a yes that was given to another list of servers', () => {
    const { ask } = facts(me);
    if (!ask) throw new Error('nothing is asked');
    void me.engine.act({ do: 'publish-add', id: MAIN, address: 'keys.example.org' });
    expect(me.answer(ask, { yes: 'on' })).toEqual([]);
    expect(facts(me).sent).toBeUndefined();
    expect(me.goal().now.phase).toBe('form');
  });

  it('goes on without sending when no server has a tick, and "Left to do" says that nobody can find the key', () => {
    for (const { name } of facts(me).servers) void me.engine.act({ do: 'publish-tick', id: MAIN, server: name, on: false });
    expect(facts(me).ask).toBeUndefined();
    void me.engine.act({ do: 'publish-next' });
    void me.engine.act({ do: 'card-used', card: 'day-a' });
    void me.engine.act({ do: 'root-away', there: ['root-a', 'root-b'] });
    expect(me.engine.view().goal).toBeUndefined();
    expect(publishLines(me)).toMatchObject([{ key: MAIN, why: 'nowhere' }]);
    const group = me.engine.view().owners[0]?.groups[0];
    expect(group?.state).toContain('Not published yet.');
    // The page asks again, with every tick back.
    void me.engine.act({ do: 'publish-open', id: MAIN });
    expect(facts(me).ask?.which).toBe('all');
    expect(send(me)).toEqual([]);
    expect(me.engine.view().owners[0]?.groups[0]?.state).not.toContain('Not published yet.');
  });

  it('goes on without sending also while a server has a tick: nothing is sent, and "Left to do" says so', () => {
    expect(facts(me).ask).toBeDefined();
    void me.engine.act({ do: 'publish-next' });
    expect(me.title()).toBe('Use day-a on this computer');
    void me.engine.act({ do: 'card-used', card: 'day-a' });
    void me.engine.act({ do: 'root-away', there: ['root-a', 'root-b'] });
    expect(publishLines(me)).toMatchObject([{ key: MAIN, why: 'nowhere' }]);
  });

  it('is asked again after a stop, and the yes that was given is not remembered', () => {
    void me.engine.act({ do: 'stop' });
    expect(me.engine.view().publish).toBeUndefined();
    me.answer(me.asks('open'), { passphrase: 'made up words only here' });
    expect(me.title()).toBe('Publish your new keys');
    expect(facts(me).ask).toBeDefined();
  });

  it('has no typed word in any View', () => {
    send(me);
    const all = JSON.stringify(me.seen);
    for (const secret of SECRETS) expect(all).not.toContain(secret);
  });
});

describe('the server list', () => {
  it('refuses an address that it cannot use, and says why', () => {
    const me = at('made');
    const add = (address: string) => {
      void me.engine.act({ do: 'publish-add', id: MAIN, address });
      return facts(me).notAdded?.why;
    };
    expect(add('')).toBe('form');
    expect(add('not a server')).toBe('form');
    expect(add('192.0.2.1')).toBe('form');
    expect(add('HTTPS://Keys.OpenPGP.org/')).toBe('there');
    expect(add('down.example.org')).toBe('silent');
    expect(add('www.example.org')).toBe('other');
    expect(facts(me).servers).toHaveLength(2);
    expect(add('keys.example.org')).toBeUndefined();
    expect(states(me)).toMatchObject({ 'keys.example.org': 'none' });
    expect(ticks(me)).toEqual(['keys.example.org']);
  });

  it('belongs to this computer: every owner has the same servers', async () => {
    // Two keys with a Publish page: a software key with its main key in the cloud beside the GPG key.
    const me = at('made');
    const { ask } = await me.engine.preview({ ...SOFTWARE, place: 'cloud' });
    if (ask) me.answer(ask, { passphrase: TYPED.passphrase });
    else void me.engine.act({ do: 'start', want: { ...SOFTWARE, place: 'cloud' } });
    for (let i = 0; i < 40 && doPlaceStep(me, wait); i++);
    const [one, two] = me.engine.view().publish ?? [];
    if (!one || !two) throw new Error('there is one public key only');
    void me.engine.act({ do: 'publish-add', id: one.id, address: 'keys.example.org' });
    expect(Object.keys(states(me, two.id))).toContain('keys.example.org');
    void me.engine.act({ do: 'publish-off', id: two.id, server: 'keyserver.ubuntu.com' });
    expect(Object.keys(states(me, one.id))).toEqual(['keys.openpgp.org', 'keys.example.org']);
  });

  it('may be empty: then nothing is asked', () => {
    const me = at('publish');
    for (const { name } of facts(me).servers) void me.engine.act({ do: 'publish-off', id: MAIN, server: name });
    expect(facts(me).servers).toEqual([]);
    expect(facts(me).ask).toBeUndefined();
    void me.engine.act({ do: 'publish-next' });
    expect(me.title()).toBe('Use day-a on this computer');
  });

  it('reads a name from what a person pastes', () => {
    expect(serverName('  HKPS://Keys.Example.org/ ')).toBe('keys.example.org');
    expect(['keys.example.org', 'a.b'].every(isServerName)).toBe(true);
    expect(['', 'keys', 'keys..org', '-a.org', 'keys.example.org:80', 'keys.example.org/a', '10.0.0.1', 'a b.org'].some(isServerName)).toBe(false);
    expect(['example-person', 'a'].every(isGitHubName)).toBe(true);
    expect(['', '-a', 'a-', 'a--b', 'a b', 'a/b', 'a'.repeat(40)].some(isGitHubName)).toBe(false);
  });
});

describe('a server with trouble', () => {
  it('that gives no answer is never "not there": it has no tick, and nothing is sent to it', () => {
    const me = at('publish-trouble');
    expect(states(me)).toEqual({ 'keys.openpgp.org': 'ok', 'keyserver.ubuntu.com': 'ok', 'keys.example.net': 'silent', 'pgp.example.org': 'none' });
    expect(facts(me).ask?.servers).toEqual(['pgp.example.org']);
    void me.engine.act({ do: 'publish-look', id: MAIN, at: 'keys.example.net' });
    expect(states(me)).toMatchObject({ 'keys.example.net': 'none' });
    expect(ticks(me)).toEqual(['keys.example.net', 'pgp.example.org']);
  });

  it('that refuses says so in its own words, loses its tick, and takes the key the next time', () => {
    const me = at('publish-trouble');
    expect(send(me)).toEqual([]);
    expect(facts(me).sent).toEqual({ to: [], refused: ['pgp.example.org'] });
    expect(facts(me).servers.at(-1)).toMatchObject({ which: 'refused', ticked: false, says: 'too many requests, try later' });
    expect(facts(me).ask).toBeUndefined();
    void me.engine.act({ do: 'publish-tick', id: MAIN, server: 'pgp.example.org', on: true });
    expect(send(me)).toEqual([]);
    expect(states(me)).toMatchObject({ 'pgp.example.org': 'ok' });
  });

  it('waits for the click in its mail, and is up to date after it', () => {
    const me = at('publish');
    send(me);
    void me.engine.act({ do: 'publish-look', id: MAIN, at: 'keys.openpgp.org' });
    expect(states(me)).toEqual({ 'keys.openpgp.org': 'ok', 'keyserver.ubuntu.com': 'ok' });
  });
});

describe('a plan that changes a published key', () => {
  it('shows what each server misses, and names in the yes what is sent', async () => {
    const me = at('made');
    void me.engine.act({ do: 'publish-github', id: MAIN, name: 'example-person' });
    await begin(me, { goal: 'add-card', key: MAIN });
    goToChange(me, 'Publish the keys of day-b');
    expect(facts(me).servers.map((s) => s.lines)).toEqual([['New here: the keys of day-b'], ['New here: the keys of day-b']]);
    expect(facts(me).ask).toMatchObject({ which: 'new-day', names: ['day-b'] });
    expect(facts(me).github.gpg).toMatchObject({ which: 'old', lines: ['New here: the keys of day-b'] });
    // The entry on GitHub has the key ID of the main key, and it has to go first.
    expect(facts(me).github.gpg.remove).toMatch(/^[0-9A-F]{4}( [0-9A-F]{4}){3}$/);
    expect(facts(me).fingerprint.endsWith(facts(me).github.gpg.remove ?? '-')).toBe(true);
  });

  it('with a lost root card sends the end of its key too, and a new fingerprint comes', async () => {
    const me = at('made');
    const old = facts(me).fingerprint;
    await begin(me, { goal: 'lost-card', card: cardId(me, 'root-a') });
    goToChange(me, 'Publish what changed');
    expect(facts(me).servers[0]?.lines).toEqual(['Ended: the main key of root-a', 'New here: the main key of root-b', 'Ended: the keys of day-a', 'New here: the keys of day-b']);
    expect(facts(me).fingerprint).not.toBe(old);
    goThrough(me, wait);
    expect(publishLines(me)).toMatchObject([{ why: 'changed' }]);
  });

  it('with the lost card of the standby key does not send the new standby key', async () => {
    const me = at('made');
    await begin(me, { goal: 'lost-card', card: cardId(me, 'root-b') });
    goToChange(me, 'Publish what changed');
    expect(facts(me).servers[0]?.lines).toEqual(['Ended: the main key of root-b']);
  });
});

describe('GitHub', () => {
  it('is not looked at before the person gave a name, and forgets it again', () => {
    const me = at('publish-behind');
    expect(facts(me).github).toMatchObject({ name: 'example-person', gpg: { which: 'ok' }, login: { which: 'old' } });
    expect(publishLines(me)).toMatchObject([{ why: 'servers' }]);
    send(me);
    expect(publishLines(me)).toMatchObject([{ why: 'github' }]);
    void me.engine.act({ do: 'publish-look', id: MAIN, at: 'github-login' });
    expect(publishLines(me)).toEqual([]);
    void me.engine.act({ do: 'publish-github', id: MAIN, name: 'not a name' });
    expect(facts(me).github.name).toBe('example-person');
    void me.engine.act({ do: 'publish-github', id: MAIN, name: '' });
    expect(facts(me).github).toMatchObject({ name: '', gpg: { which: 'ask' } });
    void me.engine.act({ do: 'publish-github-use', id: MAIN, used: false });
    expect(facts(me).github.unused).toBe(true);
  });
});

describe('a key without a page', () => {
  it('is a certificate root: no act reaches it, and "Left to do" never sends the person there', () => {
    const me = at('owners');
    expect(me.engine.view().publish?.some((p) => p.id.endsWith('root-main'))).toBe(false);
    const before = me.engine.view();
    void me.engine.act({ do: 'publish-take', id: 'me/root-main', kind: 'file' });
    void me.engine.act({ do: 'publish-add', id: 'nobody/main', address: 'keys.example.org' });
    expect(me.engine.view()).toBe(before);
  });
});
