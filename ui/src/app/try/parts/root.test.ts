import { createElement } from 'react';
import { NameSaid } from '../../areas/root/Name';
import { drawn, wordsOf } from '../../testkit';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Act, Place, View, Want } from '../../engine/types';
import { endsInRoot, rootCertificateNames, rootNameProblem } from '../../engine/root';
import { goalOf, planOf } from '../../lists/catalogue';
import { goTo as goOn, person, SECRETS, TYPED, type Person } from '../testkit';
import { NOT_IN_THE_APP, stepsOf } from './root';
import { doRootStep, goToRoot, ROOT_NAME, ROOT_WANT } from './root.testkit';

// The certificate root of the made-up engine: the steps in the order of the lists, for new cards, for cards that exist, in the
// cloud and in a locked file; what is asked; and what the person has at the end.

const wait = (milliseconds: number) => vi.advanceTimersByTime(milliseconds);
let me: Person;
beforeEach(() => {
  vi.useFakeTimers();
  me = person();
});
afterEach(() => vi.useRealTimers());

const start = (want: Partial<Want> = {}) => void me.engine.act({ do: 'start', want: { ...ROOT_WANT, ...want } });
function walk(): (string | undefined)[] {
  const titles: (string | undefined)[] = [];
  while (me.engine.view().goal) {
    titles.push(me.title());
    if (!doRootStep(me, wait)) break;
  }
  return titles;
}
const INSTALL = { kind: 'install-root', root: ROOT_NAME } as const;
const rootOf = (view: View) =>view.owners.flatMap((o) => o.groups).find((g) => g.way === 'root');
/** What the sheet of the root shows. */
const factsOf = (view: View) => view.changes?.keys.find((k) => k.id === 'me/root-main');
/** A person who has a GPG key on root-a and root-b, with ritueel open. */
function withGpg(want: Partial<Want> = {}): void {
  me.controls.jump('made');
  me.answer({ kind: 'open', then: { do: 'start', want: { ...ROOT_WANT, ...want } } }, { passphrase: TYPED.passphrase });
}

describe('a certificate root', () => {
  it('on two new cards goes through its steps, and the root is there', () => {
    start();
    expect(walk()).toEqual([
      'Name your root',
      'Choose one passphrase',
      'Make root-a ready',
      'Make root-b ready',
      'Choose two places for files',
      'Say yes to this plan',
      'Make the two root keys',
      'Save the files that can end a key',
      'Take your root certificate',
      'Put the root cards away',
    ]);
    const view = me.engine.view();
    expect(rootOf(view)).toMatchObject({ name: ROOT_NAME, tiles: [{ id: 'root-main', title: 'Root keys', things: [{ name: 'root-a' }, { name: 'root-b' }] }] });
    expect(factsOf(view)).toMatchObject({ place: 'cards', names: ['root-a', 'root-b'], out: [], savedIn: 'Folder Documents/keys' });
    // The root is the only thing the person has, so it gives the owner its name.
    expect(view.owners.map((o) => o.name)).toEqual([ROOT_NAME]);
    expect(view.just).toEqual({ made: 'root' });
    expect(view.left).toEqual([{ kind: 'calendar', day: '29 Nov 2027' }, INSTALL]);
    expect(view.cards.filter((c) => c.name).map((c) => [c.name, c.plugged, c.holds])).toEqual([
      ['root-a', false, ['A root key of your certificate root.']],
      ['root-b', false, ['A root key of your certificate root.']],
    ]);
  });

  it('on the two root cards of the GPG key makes no card ready, and asks for their PINs', () => {
    withGpg();
    goToRoot(me, 'Make the two root keys', wait);
    expect(me.goal().steps.map((s) => s.kind)).toEqual(['root-name', 'end-places', 'yes', 'touch', 'files', 'root-certificate', 'root-away']);
    expect(me.goal().now).toMatchObject({ phase: 'cards', missing: ['root-a', 'root-b'] });
    me.plugCard('root-a');
    me.plugCard('root-b');
    expect(me.asks('begin')).toMatchObject({ oldKey: false, pins: [{ card: 'root-a', which: 'root-card' }, { card: 'root-b', which: 'root-card' }] });
    walk();
    const view = me.engine.view();
    const [gpg, root] = view.owners[0]?.groups ?? [];
    expect(gpg?.tiles[0]?.text).toContain('The same cards as for your certificate root.');
    expect(root?.tiles[0]?.text).toContain('The same cards as for your GPG key.');
    expect(view.cards.find((c) => c.name === 'root-a')?.holds).toEqual(['Your published main key.', 'A root key of your certificate root.']);
    // The renewal of the root is a new day for the calendar, and it is asked once.
    expect(view.left).toEqual([{ kind: 'calendar', day: '29 Nov 2027' }, INSTALL]);
  });

  it('can take two new cards beside the cards of the GPG key', () => {
    withGpg({ newCards: true });
    expect(me.goal().steps.filter((s) => s.kind === 'new-card').map((s) => s.title)).toEqual(['Make root-c ready', 'Make root-d ready']);
    walk();
    const view = me.engine.view();
    expect(rootOf(view)?.tiles[0]?.things.map((t) => t.name)).toEqual(['root-c', 'root-d']);
    expect(rootOf(view)?.tiles[0]?.text).not.toContain('The same cards');
    expect(view.cards.find((c) => c.name === 'root-a')?.holds).toEqual(['Your published main key.']);
  });

  it.each([
    ['cloud', ['Name your root', 'Say the account and the roles', 'Sign in to AWS', 'Choose two places for files', 'Make the root key', 'Save the files that can end a key', 'Take your root certificate', 'Put the USB sticks away']],
    ['file', ['Name your root', 'Choose one passphrase', 'Say yes to this plan', 'Make the root key', 'Save your root key in two places', 'Take your root certificate', 'Put the USB sticks away']],
  ] as const)('in the %s needs no card', (place, titles) => {
    start({ place });
    expect(walk()).toEqual(titles);
    const view = me.engine.view();
    expect(rootOf(view)).toMatchObject({ tiles: [{ title: 'Root key', things: [{ name: `${place}-a`, kind: place }] }] });
    expect(factsOf(view)).toMatchObject({ place, names: [`${place}-a`] });
    expect(view.cards.filter((c) => c.name)).toEqual([]);
    expect(view.left.map((l) => l.kind)).toEqual(['calendar', 'install-root']);
    // The first area takes the click of the calendar line, also when there is no GPG key.
    void me.engine.act({ do: 'save-calendar' });
    expect(me.engine.view().left).toEqual([INSTALL]);
    expect(me.engine.view().just).toEqual({ made: 'root', calendar: true });
  });

  it('in the cloud beside a GPG key in the cloud has a name of its own', async () => {
    me.controls.jump('cloud-made');
    expect((await me.engine.preview({ ...ROOT_WANT, place: 'cloud' })).have[0]?.thing.name).toBe('cloud-b');
    me.answer({ kind: 'open', then: { do: 'start', want: { ...ROOT_WANT, place: 'cloud' } } }, { passphrase: TYPED.passphrase });
    walk();
    const tops = me.engine.view().changes?.keys.filter((k) => k.kind === 'top');
    expect(tops?.map((k) => [k.way, k.names])).toEqual([
      ['gpg', ['cloud-a']],
      ['root', ['cloud-b']],
    ]);
  });

  it('a second one is not started', async () => {
    me.controls.jump('root-cards');
    const { plan } = await me.engine.preview(ROOT_WANT);
    expect(plan).toMatchObject({ canStart: false });
    expect(plan.why).toBeTruthy();
    me.answer({ kind: 'open', then: { do: 'start', want: ROOT_WANT } }, { passphrase: TYPED.passphrase });
    expect(me.engine.view().goal).toBeUndefined();
  });

  it('has no typed secret in any View', () => {
    start();
    walk();
    const all = JSON.stringify(me.seen);
    for (const secret of SECRETS) expect(all).not.toContain(secret);
  });
});

describe('the steps of a root', () => {
  it.each([
    ['', 'empty'],
    ['Example  Lab', 'signs'],
    ['Example-', 'signs'],
    [' Example', 'signs'],
    ['Zoë Root', 'signs'],
    ['Example Root!', 'signs'],
    ['x'.repeat(46), 'signs'],
    ['x'.repeat(45), undefined],
    ['Example Lab-Root 2', undefined],
  ])('the name "%s": %s', (name, problem) => {
    expect(rootNameProblem(name)).toBe(problem);
    start();
    void me.engine.act({ do: 'root-name', name });
    expect(me.title()).toBe(problem ? 'Name your root' : 'Choose one passphrase');
  });

  it('the yes asks for the name of the root, and covers the steps that make a key', () => {
    withGpg();
    goToRoot(me, 'Say yes to this plan', wait);
    const ask = me.asks('yes');
    expect(ask.name).toBe(ROOT_NAME);
    expect(me.goal().steps[me.goal().at]).toMatchObject({ covers: ['Make the two root keys'] });
    expect(me.answer(ask, { 'yes-name': 'Person Example' })).toEqual([{ field: 'yes-name', why: 'other-name' }]);
    expect(me.title()).toBe('Say yes to this plan');
  });

  it('a late touch starts the step again, and a stop asks for the PINs again', () => {
    start();
    goToRoot(me, 'Make the two root keys', wait);
    const begin = () => me.answer(me.asks('begin'), Object.fromEntries(me.asks('begin').pins.map((p) => [`pin-${p.card}`, TYPED.pins[p.card] ?? ''])));
    // The PINs were chosen a moment ago, so they are not asked.
    expect(me.asks('begin').pins).toEqual([]);
    begin();
    me.controls.timeRunsOut();
    expect(me.goal().now).toMatchObject({ phase: 'missed', stop: { why: 'late' } });
    void me.engine.act({ do: 'again' });
    expect(me.goal().now).toMatchObject({ phase: 'run', touched: 0 });
    void me.engine.act({ do: 'stop' });
    me.answer(me.asks('open'), { passphrase: TYPED.passphrase });
    expect(me.title()).toBe('Make the two root keys');
    expect(me.asks('begin').pins.map((p) => p.card)).toEqual(['root-a', 'root-b']);
  });

  it('in AWS KMS the sign-in is looked at, and other profiles can be named', () => {
    start({ place: 'cloud' });
    goToRoot(me, 'Sign in to AWS', wait);
    void me.engine.act({ do: 'aws-yes' });
    expect(me.title()).toBe('Sign in to AWS');
    void me.engine.act({ do: 'aws-profiles', admin: 'example-admin', ceremony: 'example-ceremony' });
    expect(me.goal().now.cloud?.sessions.map((s) => s.key)).toEqual(['admin', 'ceremony']);
    void me.engine.act({ do: 'aws-other' });
    expect(me.goal().now.cloud?.sessions).toEqual([]);
    void me.engine.act({ do: 'aws-profiles', admin: 'example-admin', ceremony: 'example-ceremony' });
    void me.engine.act({ do: 'aws-yes' });
    expect(me.title()).toBe('Choose two places for files');
  });

  it('a stop while the key is made makes no key, and the step begins again', () => {
    start({ place: 'file' });
    goToRoot(me, 'Make the root key', wait);
    expect(me.goal().now.phase).toBe('work');
    void me.engine.act({ do: 'stop' });
    wait(10_000);
    expect(me.goal()).toMatchObject({ open: false });
    expect(me.title()).toBe('Make the root key');
    me.answer(me.asks('open'), { passphrase: TYPED.passphrase });
    expect(me.goal().now.phase).toBe('work');
    wait(2000);
    expect(me.goal().now.phase).toBe('done');
    wait(1900);
    expect(me.title()).toBe('Save your root key in two places');
  });

  it('the certificate is saved where the person says, and once', () => {
    start({ place: 'file' });
    goToRoot(me, 'Take your root certificate', wait);
    expect(me.goal().now.root?.certificate).toMatchObject({ root: ROOT_NAME, until: '29 Dec 2029', savedIn: 'Folder Documents/keys' });
    // One key in a file: one fingerprint, and no name before it.
    expect(me.goal().now.root?.certificate?.prints.map((p) => p.name)).toEqual(['']);
    void me.engine.act({ do: 'root-certificate-place' });
    void me.engine.act({ do: 'choose-use', place: '/media/person/SAFE-1', names: [] });
    expect(me.goal().now.root?.certificate?.savedIn).toBe('USB stick SAFE-1');
    void me.engine.act({ do: 'root-certificate-save' });
    expect(me.goal().now.phase).toBe('done');
    void me.engine.act({ do: 'root-certificate-place' });
    void me.engine.act({ do: 'root-certificate-save' });
    expect(me.goal().now.root?.certificate?.savedIn).toBe('USB stick SAFE-1');
    wait(2200);
    walk();
    expect(factsOf(me.engine.view())?.savedIn).toBe('USB stick SAFE-1');
  });

  it('a root card that is not put away stays in "Left to do"', () => {
    start();
    goToRoot(me, 'Put the root cards away', wait);
    void me.engine.act({ do: 'root-away', there: ['root-a', 'day-a'] });
    const { left } = me.engine.view();
    expect(left).toEqual([{ kind: 'card-place', card: 'root-b', apartFrom: 'root-a' }, { kind: 'calendar', day: '29 Nov 2027' }, INSTALL]);
    expect(factsOf(me.engine.view())?.out).toEqual(['root-b']);
    void me.engine.act({ do: 'card-placed', card: 'root-b' });
    expect(me.engine.view().left.map((l) => l.kind)).toEqual(['calendar', 'install-root']);
  });

  it('an act of another step changes nothing', () => {
    start();
    const others: Act[] = [{ do: 'account-yes' },{ do: 'root-certificate-save' }, { do: 'root-certificate-place' }, { do: 'root-away', there: ['root-a'] }, { do: 'next' }];
    for (const act of others) void me.engine.act(act);
    expect(me.title()).toBe('Name your root');
  });

  it('a GPG key can be made after the root, on cards of its own', () => {
    me.controls.jump('root-cards');
    me.answer({ kind: 'open', then: { do: 'start', want: { ...ROOT_WANT, way: 'gpg', old: true } } }, { passphrase: TYPED.passphrase });
    goOn(me, 'Make the two main keys', wait);
    expect(me.goal().steps[me.goal().at]).toMatchObject({ cards: ['root-c', 'root-d'] });
  });
});

describe('the lists and a root', () => {
  it.each(['cards', 'cloud', 'file'] as Place[])('every step for a root on %s has its place in the app', (place) => {
    const plan = planOf({ goal: 'make-root', key: 'root', place }, {});
    expect(plan).toBeDefined();
    const lost = (plan?.steps ?? []).filter((s) => !stepsOf(s, ['root-a', 'root-b'], place).length && !NOT_IN_THE_APP.has(s.kind)).map((s) => s.kind);
    expect(lost).toEqual([]);
    expect(goalOf('make-root')?.guide).toBeTruthy();
  });

  it.each(['cards', 'cloud', 'file'] as Place[])('the result and the plan for a root on %s', async (place) => {
    const preview = await me.engine.preview({ ...ROOT_WANT, place });
    expect(preview.have.map((h) => h.thing.name)).toEqual([...(place === 'cards' ? ['root-a', 'root-b'] : [`${place}-a`]), 'root certificate']);
    expect(JSON.stringify(preview)).not.toMatch(/\{(root|daily|new)[a-z-]*\d*\}/);
    expect(preview.plan.canStart).toBe(true);
    expect(!!preview.risk).toBe(place === 'file');
    expect(JSON.stringify(preview).split('can be copied without a trace').length - 1).toBe(place === 'file' ? 1 : 0);
    // Without a GPG key on two cards the program can make a root in the cloud only.
    expect(preview.notBuilt?.join(' ')).toMatch(
      place === 'cloud' ? /^This is built, and was never run against the real cloud service\. Here you can click through it\.$/ : /not built yet.*Here you can click through it\.$/,
    );
    expect(preview.plan.rows).toHaveLength(4);
    expect(me.engine.view().goal).toBeUndefined();
  });

  it('two cards that exist are what the program can do, and the words say that they exist', async () => {
    me.controls.jump('made');
    const same = await me.engine.preview(ROOT_WANT);
    expect(same.notBuilt).toEqual(['This is built, and proven with test keys only.', 'Here you can click through it.']);
    expect(same.have[0]?.text).toContain('It already holds your published main key.');
    expect(same.plan.ready).toContain('root-a and the PIN of root-a, 6 to 8 characters');
    expect(same.plan.ready).toMatch(/\. Do not type the PIN that you use for websites\.$/);
    expect(same.ask).toMatchObject({ kind: 'open' });
    const fresh = await me.engine.preview({ ...ROOT_WANT, newCards: true });
    expect(fresh.have.map((h) => h.thing.name)).toEqual(['root-c', 'root-d', 'root certificate']);
    expect(fresh.notBuilt?.[0]).toBe('A certificate root on two new cards is not built yet.');
    expect(fresh.plan.ready).toContain('an empty card for root-c');
    expect(fresh.plan.minutes).toBeGreaterThan(same.plan.minutes);
  });
});

describe('the name of a root', () => {
  it.each([
    ['Example', false, 'Example Root A'],
    ['Example Root', true, 'Example Root Root A'],
    ['example root ', true, 'example root Root A'],
    ['Root', true, 'Root Root A'],
    ['Beetroot', false, 'Beetroot Root A'],
  ])('“%s”: the hint and the names of the certificates', (name, hint, first) => {
    expect(endsInRoot(name)).toBe(hint);
    expect(rootCertificateNames(name, ['A', 'B'])[0]).toBe(first);
    const said = wordsOf(drawn(me.engine.view(), createElement(NameSaid, { name, labels: ['A', 'B'] })));
    expect(said).toContain(`Your certificates will be called: ${first} and `);
    expect(said.includes('ritueel adds the word Root itself')).toBe(hint);
  });

  it('is taken as it was typed, also with the hint', () => {
    start();
    goOn(me, 'Name your root', wait);
    expect(me.goal().steps[me.goal().at]).toMatchObject({ kind: 'root-name', labels: ['A', 'B'] });
    void me.engine.act({ do: 'root-name', name: 'Example Root' });
    walk();
    expect(rootOf(me.engine.view())).toBeDefined();
    expect(JSON.stringify(me.engine.view())).toContain('"Example Root"');
  });
});
