import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { doPlaceStep, goToPlace, nameOf, PLACES, PROJECT, SOFTWARE, SOFTWARE_WANTS } from '../../areas/places/testkit';
import { AREAS } from '../../areas';
import type { Want } from '../../engine/types';
import { planOf } from '../../lists/catalogue';
import { person,SECRETS, TYPED, WANT, type Person } from '../testkit';
import { NOT_IN_THE_APP } from './first';

// The made-up engine for keys that live in no card, and for the GPG key for software: each place that a person can choose has
// its steps, in the order of the lists, and a step without a card needs no card.

const wait = (milliseconds: number) => vi.advanceTimersByTime(milliseconds);
let me: Person;
beforeEach(() => {
  vi.useFakeTimers();
  me = person();
});
afterEach(() => vi.useRealTimers());
const start = (want: Want) => void me.engine.act({ do: 'start', want });
/** Goes through the whole goal, and gives the titles of its steps. */
function titles(want: Want): (string | undefined)[] {
  start(want);
  const seen: (string | undefined)[] = [];
  do seen.push(me.title());
  while (doPlaceStep(me, wait) && me.engine.view().goal);
  expect(me.engine.view().goal).toBeUndefined();
  return seen;
}
/** The goal of now, or the one that was finished last. */
const goal = () => me.seen.findLast((v) => v.goal)?.goal ?? me.goal();
const kinds = () => goal().steps.map((s) => s.kind);
const needsCards = () => goal().steps.flatMap((s) => (s.kind === 'new-card' ? [s.card] : []));

describe('the own GPG key', () => {
  it('in the cloud, with a signing key in the cloud', () => {
    expect(titles({ ...WANT, place: 'cloud', cloudSign: true })).toEqual([
      'Open your old key',
      'Choose one passphrase',
      'Check your cloud account',
      'Choose two places for files',
      'Say yes to this plan',
      'Make the main key',
      'Save the files that can end a key',
      'Make day-a ready',
      'Make the keys of day-a',
      'Check the account of sign-a',
      'Make sign-a',
      'The main key signs for sign-a',
      'Publish your new keys',
      'Use sign-a in your workflow',
      'Use day-a on this computer',
      'Put the USB sticks away',
    ]);
    expect(kinds().slice(-4)).toEqual(['publish', 'use-key', 'use-card', 'root-away']);
    expect(goal().parts).toEqual(['Prepare', 'Main key', 'Day-to-day card', 'Signing key', 'Publish', 'Put away']);
    expect(needsCards()).toEqual(['day-a']);
  });

  it('in a locked file: an old key is locked, and without one a new key is made', () => {
    const rest = ['Save your main key in two places', 'Make day-a ready', 'Make the keys of day-a', 'Publish your new keys', 'Use day-a on this computer', 'Put the USB sticks away'];
    expect(titles({ ...WANT, place: 'file' })).toEqual(['Open your old key', 'Choose one passphrase', 'Say yes to this plan', 'Lock your main key', ...rest]);
    me = person();
    expect(titles({ ...WANT, place: 'file', old: false })).toEqual(['Say whose keys these are', 'Choose one passphrase', 'Say yes to this plan', 'Make the main key', ...rest]);
  });

  it('on cards, with a signing key in the cloud: only root-a signs for it', () => {
    start({ ...WANT, cloudSign: true });
    goToPlace(me, 'The main key signs for sign-a', wait);
    expect(me.goal().steps[me.goal().at]).toMatchObject({ kind: 'touch', cards: ['root-a'], touches: 2, beside: { thing: { name: 'sign-a', kind: 'cloud' }, signs: false } });
  });

  it('that lives in no card asks for the day-to-day card alone', () => {
    start({ ...WANT, place: 'file', days: 2 });
    goToPlace(me, 'Make the keys of day-b', wait);
    expect(me.goal().steps[me.goal().at]).toMatchObject({ cards: ['day-b'], touches: 4, needs: 'day-b, about 4 touches, 2 minutes', beside: { thing: { name: 'file-a' }, signs: true } });
  });

  it('is asked a yes that covers every step that makes a key or signs', () => {
    start({ ...WANT, place: 'cloud', cloudSign: true });
    const yes = me.goal().steps.find((s) => s.kind === 'yes');
    expect(yes?.kind === 'yes' && yes.covers).toEqual(['Make the main key', 'Make the keys of day-a', 'Make sign-a', 'The main key signs for sign-a', 'Publish your new keys']);
  });
});

describe('the GPG key for software', () => {
  it.each(SOFTWARE_WANTS.map((want) => [nameOf(want), want] as const))('%s', async (_, want) => {
    const preview = await me.engine.preview(want);
    expect(preview.plan.canStart).toBe(true);
    expect(preview.have.map((h) => h.thing.name)).toEqual([...{ cards: ['root-a', 'root-b'], cloud: ['cloud-a'], file: ['file-a'] }[want.place], 'sign-a']);
    expect(JSON.stringify(preview)).not.toMatch(/\{(root|sign)-\d\}/);
    expect(!!preview.risk).toBe(want.place === 'file' || !!want.sharedAccount);

    const seen = titles(want);
    expect(seen.slice(0, 2)).toEqual(['Name your project', 'Choose one passphrase']);
    // With the main keys on cards the keyring file stands in the place of publishing.
    const cards = want.place === 'cards';
    expect(seen.slice(-3)).toEqual([cards ? 'Save the file that checks your releases' : 'Publish your new keys', 'Use sign-a in your release', cards ? 'Put the root cards away' : 'Put the USB sticks away']);
    expect(kinds().slice(-3)).toEqual([cards ? 'keyring' : 'publish', 'use-key', 'root-away']);
    expect(needsCards()).toEqual([...(want.place === 'cards' ? ['root-a', 'root-b'] : []), ...(want.signPlace === 'cards' ? ['sign-a'] : [])]);
    // One yes, before the first step that makes a key.
    const order = kinds();
    expect(order.filter((k) => k === 'yes')).toHaveLength(1);
    expect(order.indexOf('yes')).toBe(order.findIndex((k) => k === 'touch' || k === 'make-key') - 1);
    // The plan names as many parts as the goal has, and the new cards are counted from one.
    expect(preview.plan.rows).toHaveLength(goal().parts.length);
    expect(goal().steps.flatMap((s) => (s.kind === 'new-card' ? [s.nth] : []))).toEqual(needsCards().map((_, i) => i + 1));
  });

  it.each(PLACES.flatMap((place) => PLACES.map((below) => [place, below] as const)))('main key: %s, signing key: %s: no step of the lists is lost', (place, below) => {
    const plan = planOf({ goal: 'make-software', key: 'software', place, below, oldKey: false, dailyCards: 0 }, { '{sign-1}': 'sign-a', '{root-1}': 'root-a', '{root-2}': 'root-b' });
    start({ ...SOFTWARE, place, signPlace: below });
    const title: Record<string, string> = {
      'name-project': 'Name your project',
      'set-up-daily-card': 'Make sign-a ready',
      'adopt-root-card': 'Make root-a ready',
      'make-main-keys': 'Make the two main keys',
      'keep-revocation-files': 'Save the files that can end a key',
      'make-cloud-key': 'Make the main key',
      'make-file-key': 'Make the main key',
      'save-key-file': 'Save your main key in two places',
      'make-signing-key': below === 'cards' ? 'Make the signing key of sign-a' : 'Make sign-a',
      'bind-signing-key': below === 'cards' ? 'Make the signing key of sign-a' : 'The main key signs for sign-a',
      publish: place === 'cards' ? 'Save the file that checks your releases' : 'Publish your new keys',
      'use-signing-key': 'Use sign-a in your release',
      'store-cards': 'Put the root cards away',
    };
    const steps = me.goal().steps.map((s) => s.title);
    // A signing key in AWS KMS under root cards has its own steps in place of these.
    const inAws = place === 'cards' && below === 'cloud';
    if (inAws) expect(steps).toEqual(expect.arrayContaining(['Say where your signing key lives', 'Sign in to AWS', 'Make the signing key in AWS KMS']));
    for (const { kind, group } of plan?.steps ?? []) {
      if (NOT_IN_THE_APP.has(kind) || (inAws && group === 'signing')) continue;
      expect(steps, kind).toContain(kind === 'check-cloud-account' ? (group === 'signing' ? 'Check the account of sign-a' : 'Check your cloud account') : title[kind]);
    }
  });

  it('asks the name of the project as its yes, and never the name of a person', () => {
    start({ ...SOFTWARE, place: 'cloud' });
    goToPlace(me, 'Say yes to this plan', wait);
    expect(me.asks('yes').name).toBe(PROJECT.name);
    expect(JSON.stringify(me.seen)).not.toContain('Person Example');
  });

  it('has no typed word in any View', () => {
    titles({ ...SOFTWARE, signPlace: 'cards' });
    const all = JSON.stringify(me.seen);
    for (const secret of SECRETS) expect(all).not.toContain(secret);
  });

  it('takes two new root cards, also when the person has root cards already', async () => {
    me.controls.jump('made');
    const want: Want = { ...SOFTWARE, signPlace: 'cards' };
    for (const newCards of [false, true]) {
      const preview = await me.engine.preview({ ...want, newCards });
      expect(preview.have.map((h) => h.thing.name)).toEqual(['root-c', 'root-d', 'sign-a']);
      expect(preview.plan.ready).not.toContain('with their PINs');
    }
    const preview = await me.engine.preview(want);
    me.answer(preview.ask ?? { kind: 'old-key' }, { passphrase: TYPED.passphrase });
    expect(needsCards()).toEqual(['root-c', 'root-d', 'sign-a']);
    expect(kinds()).not.toContain('passphrase');
  });
});

describe('a signing card', () => {
  it('has a GPG PIN, and signs together with root-a or with a main key that needs no card', () => {
    start({ ...SOFTWARE, signPlace: 'cards' });
    goToPlace(me, 'Make sign-a ready', wait);
    me.plugNew();
    expect(me.asks('new-pin').pin).toMatchObject({ card: 'sign-a', which: 'gpg', shortest: 6, longest: 127 });
    goToPlace(me, 'Make the signing key of sign-a', wait);
    expect(me.goal().steps[me.goal().at]).toMatchObject({ cards: ['sign-a', 'root-a'], touches: 4 });
    me = person();
    start({ ...SOFTWARE, place: 'cloud', signPlace: 'cards' });
    goToPlace(me, 'Make the signing key of sign-a', wait);
    expect(me.goal().steps[me.goal().at]).toMatchObject({ cards: ['sign-a'], touches: 2, beside: { thing: { name: 'cloud-a' }, signs: true } });
  });
});

describe('a cloud account', () => {
  it('is shown, and the other one instead when the person wants to see it', () => {
    start({ ...SOFTWARE, place: 'cloud', sharedAccount: true });
    goToPlace(me, 'Check your cloud account', wait);
    expect(me.goal().now.account).toMatchObject({ name: 'example-keys', proposed: true });
    void me.engine.act({ do: 'account-other' });
    expect(me.goal().now.account).toMatchObject({ name: 'example-services', proposed: false });
    goToPlace(me, 'Check the account of sign-a', wait);
    // The account that was chosen for the main key is the one that both keys share.
    expect(me.goal().now.account).toMatchObject({ name: 'example-services', signs: 'release-signer', withMain: true });
    void me.engine.act({ do: 'account-other' });
    expect(me.goal().now.account?.name).toBe('example-services');
  });

  it('of the signing key says where the main key is only when that is in the cloud too', () => {
    for (const [place, withMain] of [['cloud', false], ['file', undefined]] as const) {
      me = person();
      start({ ...SOFTWARE, place });
      goToPlace(me, 'Check the account of sign-a', wait);
      expect(me.goal().now.account?.name).toBe('example-release');
      expect(me.goal().now.account?.withMain).toBe(withMain);
    }
  });
});

describe('a step that ritueel does by itself', () => {
  beforeEach(() => {
    start({ ...WANT, place: 'cloud' });
    goToPlace(me, 'Make the main key', wait);
  });

  it('works, says that it is ready, and goes on', () => {
    expect(me.goal().now.phase).toBe('work');
    wait(2000);
    expect(me.goal().now.phase).toBe('done');
    wait(1900);
    expect(me.title()).toBe('Save the files that can end a key');
  });

  it('starts again after a stop in the middle, and is not done twice after a stop at its end', () => {
    void me.engine.act({ do: 'stop' });
    wait(60_000);
    expect(me.goal()).toMatchObject({ open: false });
    me.answer(me.asks('open'), { passphrase: TYPED.passphrase });
    expect(me.title()).toBe('Make the main key');
    expect(me.goal().now.phase).toBe('work');
    wait(2000);
    void me.engine.act({ do: 'stop' });
    expect(me.title()).toBe('Save the files that can end a key');
  });

  it('that locks the old key asks for its passphrase again after a stop, and not before', () => {
    me = person();
    start({ ...WANT, place: 'file' });
    goToPlace(me, 'Lock your main key', wait);
    expect(me.goal().now.phase).toBe('work');
    void me.engine.act({ do: 'stop' });
    me.answer(me.asks('open'), { passphrase: TYPED.passphrase });
    expect(me.title()).toBe('Lock your main key');
    // Nothing is made while the old key is closed.
    wait(60_000);
    const ask = me.asks('begin');
    expect(ask).toMatchObject({ pins: [], oldKey: true });
    expect(me.answer(ask, { 'old-passphrase': '' })).toEqual([{ field: 'old-passphrase', why: 'empty' }]);
    expect(me.answer(ask, { 'old-passphrase': TYPED.old })).toEqual([]);
    expect(me.goal().now.phase).toBe('work');
    wait(3900);
    expect(me.title()).toBe('Save your main key in two places');
  });

  it('is passed by no act', () => {
    for (const what of ['next', 'account-yes', 'use-read', 'account-other', 'again'] as const) void me.engine.act({ do: what });
    void me.engine.act({ do: 'project', ...PROJECT });
    expect(me.title()).toBe('Make the main key');
  });
});

describe('what a release needs', () => {
  it('names the key and the public key file, and is followed by the last step', () => {
    me.controls.jump('software-use');
    expect(me.goal().now.use).toEqual({ at: `arn:aws:kms:eu-west-1:${'3333'.concat('0000', '3333')}:key/example-sign-a`, publicKey: 'example-tool-public-key.asc' });
    void me.engine.act({ do: 'use-read' });
    expect(me.title()).toBe('Put the root cards away');
  });
});

describe('your keys', () => {
  const tiles = () => me.engine.view().owners.flatMap((o) => o.groups.flatMap((g) => g.tiles.map((t) => [g.way, t.title, t.things.map((x) => x.name).join()])));

  it('a GPG key in the cloud with its signing key', () => {
    me.controls.jump('cloud-made');
    expect(tiles()).toEqual([
      ['gpg', 'Main key', 'cloud-a'],
      // The key from before ritueel is valid until the person ends it.
      ['gpg', 'Old GPG key', 'old key'],
      ['gpg', 'day-a', 'day-a'],
      ['gpg', 'sign-a', 'sign-a'],
    ]);
    expect(me.engine.view().cards.filter((c) => c.name).map((c) => c.name)).toEqual(['day-a']);
    expect(me.engine.view().left.map((l) => l.kind)).toEqual(['old-key-day']);
  });

  it('a software key alone belongs to the project', () => {
    me.controls.jump('software-made');
    expect(me.engine.view().owners.map((o) => o.name)).toEqual([PROJECT.name]);
    expect(me.engine.view().cards.filter((c) => c.role === 'root').map((c) => c.holds)).toEqual([
      ['Your published main key of “Example Tool”.'],
      ['Your standby main key of “Example Tool”.'],
    ]);
  });

  it('a GPG key and a software key: each has its cards, and no name is used twice', async () => {
    me.controls.jump('both-made');
    const view = me.engine.view();
    expect(view.cards.find((c) => c.name === 'root-a')?.holds).toEqual(['Your published main key.']);
    expect(view.cards.find((c) => c.name === 'root-c')?.holds).toEqual(['Your published main key of “Example Tool”.']);
    expect(view.cards.find((c) => c.name === 'sign-a')?.holds).toEqual(['A signing key for the releases of “Example Tool”.']);
    const next = await me.engine.preview({ ...WANT, cloudSign: true });
    expect(next.have.map((h) => h.thing.name)).toEqual(['root-e', 'root-f', 'day-b', 'sign-b']);
  });
});

describe('the area', () => {
  it('has a page for each of its steps and words for its steps with touches', () => {
    expect(Object.keys(AREAS.places?.steps ?? {}).sort()).toEqual(['cloud-account', 'keyring', 'make-key', 'project', 'sign-account', 'use-key']);
    expect(Object.keys(AREAS.places?.runs ?? {}).sort()).toEqual(['bind-key', 'sign-key']);
  });
  it('begins a step with touches with the questions that it needs, and no others', () => {
    me.controls.jump('software-bind');
    expect(me.goal().now.ask).toMatchObject({ kind: 'yes', name: PROJECT.name });
  });
});
