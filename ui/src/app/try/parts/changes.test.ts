import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { at, begin, cardId, doChange, endFields, goThrough } from '../../areas/changes/testkit';
import type { Place, View } from '../../engine/types';
import { SECRETS, TYPED } from '../testkit';

// What happens to keys and cards that exist: which steps come, what ends, what is asked, and what stays.

const wait = (milliseconds: number) => vi.advanceTimersByTime(milliseconds);
beforeEach(() => void vi.useFakeTimers());
afterEach(() => void vi.useRealTimers());

const keys = (view: View) => view.changes?.keys ?? [];
const key = (view: View, id: string) => keys(view).find((k) => k.id === id);
const card = (view: View, name: string) => view.changes?.cards.find((c) => view.cards.find((v) => v.id === c.id)?.name === name);
const kinds = (view: View) => view.left.map((l) => l.kind);

describe('a lost day-to-day card', () => {
  it('ends its keys, offers a new card, and puts the root card back', async () => {
    const me = at('made');
    const want = { goal: 'lost-card', card: cardId(me, 'day-a') } as const;
    const plan = await begin(me, want);
    expect(plan.canStart).toBe(true);
    expect(plan.rows.map((r) => r.title)).toEqual(['End the keys of day-a', 'New card', 'Put root-a back']);
    expect(goThrough(me, wait, false)).toEqual(['End the keys of day-a', 'Make a new day-to-day card', 'Put root-a back in its place']);
    const view = me.engine.view();
    expect(view.goal).toBeUndefined();
    expect(key(view, 'me/day-a')?.gone?.why).toBe('lost');
    expect(view.cards.find((c) => c.name === 'day-a')?.lost).toBe(true);
    expect(kinds(view)).toContain('no-day-card');
    // It cannot be lost twice, and it cannot be plugged in.
    expect(card(view, 'day-a')?.lost).toBeUndefined();
    me.plugCard('day-a');
    expect(me.engine.view().cards.find((c) => c.name === 'day-a')?.plugged).toBe(false);
  });

  it('makes a new card at once when the person wants it, and publishes its keys', async () => {
    const me = at('made');
    await begin(me, { goal: 'lost-card', card: cardId(me, 'day-a') });
    expect(goThrough(me, wait)).toEqual(['End the keys of day-a', 'Make a new day-to-day card', 'Make day-b ready', 'Make the keys of day-b', 'Publish the keys of day-b', 'Put root-a back in its place']);
    expect(me.engine.view().goal).toBeUndefined();
    expect(key(me.engine.view(), 'me/day-b')).toBeDefined();
  });

  it('asks for the PIN and the name, and spends no try on a wrong name', async () => {
    const me = at('made');
    await begin(me, { goal: 'lost-card', card: cardId(me, 'day-a') });
    me.plugCard('root-a');
    const ask = me.asks('end');
    expect(me.answer(ask, {})).toEqual([
      { field: 'pin-root-a', why: 'empty' },
      { field: 'end-name', why: 'other-name' },
    ]);
    expect(me.answer(ask, endFields(ask, 'yes'))).toEqual([{ field: 'end-name', why: 'other-name' }]);
    expect(me.goal().now.phase).toBe('ready');
    expect(me.asks('end').pins[0]?.triesLeft).toBe(3);
    expect(me.answer(ask, endFields(ask))).toEqual([]);
    expect(me.goal().now.phase).toBe('run');
    // A late touch starts the step again. The yes was given, so it is not asked twice.
    me.controls.timeRunsOut();
    expect(me.goal().now.phase).toBe('missed');
    void me.engine.act({ do: 'again' });
    expect(me.goal().now.phase).toBe('run');
  });

  it('has no typed word in any View', async () => {
    const me = at('made');
    await begin(me, { goal: 'lost-card', card: cardId(me, 'day-a') });
    goThrough(me, wait);
    const all = JSON.stringify(me.seen);
    for (const secret of [...SECRETS, TYPED.passphrase]) expect(all).not.toContain(secret);
  });
});

describe('a lost root card', () => {
  it('of one owner: the standby takes over, the day-to-day card is a new card', async () => {
    const me = at('made');
    const plan = await begin(me, { goal: 'lost-card', card: cardId(me, 'root-a') });
    expect(plan.lead).toContain('New cards that you need: 2 (one root card and one day-to-day card).');
    const titles = goThrough(me, wait);
    expect(titles).toEqual([
      'End your published main key on root-a',
      'Make day-b ready',
      'Make the keys of day-b',
      'Make root-c ready',
      'Choose two places for files',
      'Make the keys of root-c',
      'Save the new files that can end a key',
      'Publish what changed',
      'Put the root cards away',
    ]);
    expect(me.engine.view().goal).toBeUndefined();
    expect(me.engine.view().cards.find((c) => c.name === 'root-a')?.lost).toBe(true);
  });

  it('with keys of several owners: one yes for each key, with the name that it belongs to', async () => {
    const me = at('owners');
    await begin(me, { goal: 'lost-card', card: cardId(me, 'root-a') });
    const names: string[] = [];
    for (let i = 0; i < 3; i++) {
      if (me.goal().now.missing?.length) me.plugCard('root-b');
      names.push(me.asks('end').name);
      doChange(me, wait);
    }
    expect(names).toEqual(['Person Example', 'Example Home Root', 'Example Lab Root']);
    expect(me.goal().steps[me.goal().at]?.kind).toBe('new-card');
  });

  it('of a certificate root that was made here: a new certificate file, both cards away, and the root is whole again', async () => {
    const me = at('root-cards');
    await begin(me, { goal: 'lost-card', card: cardId(me, 'root-a') });
    const titles = goThrough(me, wait);
    expect(titles.slice(-2)).toEqual(['Take your new root certificate', 'Put the root cards away']);
    const view = me.engine.view();
    expect(view.goal).toBeUndefined();
    expect(key(view, 'me/root-main')).toMatchObject({ names: ['root-b', 'root-c'], out: [] });
    expect(view.cards.find((c) => c.name === 'root-a')?.lost).toBe(true);
    // The new file is about the new pair, and it names the root that it belongs to.
    expect(me.seen.some((v) => v.goal?.now.root?.certificate?.root === 'Example Lab Root')).toBe(true);
  });

  it('afterwards no key is on it, and nobody has two root cards with the same name', () => {
    const view = at('lost-after').engine.view();
    expect(card(view, 'root-a')?.keys).toEqual([]);
    expect(key(view, 'me/main')?.names).toEqual(['root-b', 'root-e']);
    expect(key(view, 'me/root-main')?.names).toContain('root-e');
    expect(key(view, 'lab/root-main')?.names).toContain('root-e');
    expect(key(view, 'company/root-main')?.names).toEqual(['root-c', 'root-d']);
    expect(keys(view).filter((k) => k.kind === 'day' && !k.gone).map((k) => k.names[0])).toEqual(['day-c', 'day-d']);
    expect(new Set(view.cards.map((c) => c.name)).size).toBe(view.cards.length);
  });
});

describe('one more day-to-day card', () => {
  it('has the yes before the first step that signs, is published, and ends with the root card in its place', async () => {
    const me = at('made');
    await begin(me, { goal: 'add-card', key: 'me/main' });
    expect(goThrough(me, wait)).toEqual(['Make day-b ready', 'Say yes to this plan', 'Make the keys of day-b', 'Publish the keys of day-b', 'Put root-a back in its place']);
    expect(me.engine.view().goal).toBeUndefined();
  });
});

describe('a new main key', () => {
  const FIRST: Record<'cards' | 'file', string[]> = {
    cards: ['Choose the last day of the overlap', 'Make root-c ready', 'Make root-d ready', 'Choose two places for files', 'Say yes to this plan', 'Make the two new main keys', 'Save the new files that can end a key'],
    file: ['Say yes to this plan', 'Make the new main key', 'Save your new main key in two places'],
  };
  it.each(['cards', 'file'] as const)('from cards to %s goes through to its end', async (place) => {
    const me = at('made');
    const plan = await begin(me, { goal: 'replace', key: 'me/main', place });
    expect(plan.canStart).toBe(true);
    expect(plan.result?.risk !== undefined).toBe(place === 'file');
    const titles = goThrough(me, wait);
    expect(titles.slice(0, FIRST[place].length)).toEqual(FIRST[place]);
    expect(titles).toContain(`The old main key signs for the new one`);
    expect(titles.slice(-2)).toEqual(['Publish your new main key', place === 'cards' ? 'Put the root cards away' : 'Put root-a back in its place']);
    expect(me.engine.view().goal).toBeUndefined();
  });

  it('in the cloud, for a root and for software is a plan to read', async () => {
    const me = at('owners');
    for (const want of [
      { goal: 'replace', key: 'me/main', place: 'cloud' },
      { goal: 'replace', key: 'lab/root-main', place: 'cards' },
      { goal: 'replace', key: 'company/software-main', place: 'file' },
    ] as const) {
      const plan = await me.engine.change(want);
      expect(plan.canStart, want.key).toBe(false);
      // One reason is enough: "not built yet", or "described here, but it cannot be played yet".
      expect([plan.notBuilt, plan.why].filter(Boolean), want.key).toHaveLength(1);
      void me.engine.act({ do: 'change', want });
      expect(me.engine.view().goal, want.key).toBeUndefined();
    }
  });

  it('is offered in every place, and not while an old key is still valid', () => {
    expect(key(at('made').engine.view(), 'me/main')?.places.map((p) => p.place)).toEqual<Place[]>(['cards', 'cloud', 'file']);
    expect(key(at('in-file').engine.view(), 'me/main')?.places.map((p) => p.place)).toEqual<Place[]>(['file', 'cards', 'cloud']);
    expect(key(at('beside').engine.view(), 'me/main')?.places).toEqual([]);
  });
});

describe('a root key on cards', () => {
  it('gets one more key on a new card, and the replaced one can end then', async () => {
    const me = at('root-cards');
    const root = me.engine.view().changes?.keys.find((k) => k.way === 'root' && k.place === 'cards');
    const old = root?.cards[0];
    if (!root || !old) throw new Error('no root on cards');
    expect((await me.engine.change({ goal: 'end', key: root.id })).canStart).toBe(false);

    await begin(me, { goal: 'replace', key: root.id, place: 'cards', card: old.id });
    const titles = goThrough(me, wait);
    expect(titles).toContain('Choose the last day');
    expect(titles).toContain('Make the new root key');
    expect(me.engine.view().goal).toBeUndefined();
    expect(key(me.engine.view(), root.id)?.names).toHaveLength(root.names.length + 1);

    await begin(me, { goal: 'end', key: root.id });
    expect(goThrough(me, wait)).toContain(`End the root key on ${old.name}`);
    expect(key(me.engine.view(), root.id)?.names).not.toContain(old.name);
  });
});

describe('the end of an old key', () => {
  it('has a day that the person chooses, and never one that is over', () => {
    const me = at('beside');
    const day = { year: 2027, month: 3, day: 1 };
    void me.engine.act({ do: 'end-day', key: 'me/old', day });
    expect(key(me.engine.view(), 'me/old')?.end).toEqual({ day, text: '1 Mar 2027', due: false });
    void me.engine.act({ do: 'end-day', key: 'me/old', day: { year: 2020, month: 1, day: 1 } });
    expect(key(me.engine.view(), 'me/old')?.end?.day).toEqual(day);
  });

  it('is asked for without a day, and due on its day', () => {
    const me = at('brought');
    expect(kinds(me.engine.view())).toEqual(['old-key-day']);
    void me.engine.act({ do: 'end-day', key: 'me/brought', day: { year: 2027, month: 3, day: 1 } });
    expect(kinds(me.engine.view())).toEqual([]);
    expect(kinds(at('due').engine.view())).toEqual(['old-key-due']);
  });

  it('ends the main key and the day-to-day keys below it, and leaves the old cards', async () => {
    const me = at('due');
    const plan = await begin(me, { goal: 'end', key: 'me/old' });
    expect(plan.warn).toBeUndefined();
    expect(goThrough(me, wait)).toEqual(['End the old main key', 'Mark the old cards']);
    const view = me.engine.view();
    expect(view.goal).toBeUndefined();
    expect(key(view, 'me/old')).toBeUndefined();
    expect(card(view, 'root-a')?.gone?.why).toBe('main-key');
    expect(key(view, 'me/day-a')?.gone?.why).toBe('main-key');
    expect(key(view, 'me/main')?.places).not.toEqual([]);
  });

  it('needs no card for the GPG key from before ritueel', async () => {
    const me = at('brought');
    const plan = await begin(me, { goal: 'end', key: 'me/brought' });
    expect(plan.warn).toContain('You have not chosen a day yet.');
    expect(me.asks('end').pins).toEqual([]);
    goThrough(me, wait);
    expect(key(me.engine.view(), 'me/brought')).toBeUndefined();
  });
});

describe('plans to read', () => {
  it.each([
    { goal: 'renew', key: 'me/main' },
    { goal: 'renew', key: 'lab/root-main' },
    { goal: 'renew', key: 'company/software-main' },
    { goal: 'stolen', key: 'company/sign-a' },
    { goal: 'stolen', key: 'me/service-example-nas' },
    { goal: 'practise', way: 'gpg' },
    { goal: 'practise', way: 'root' },
    { goal: 'practise', way: 'software' },
  ] as const)('%o says that it cannot be played', async (want) => {
    const plan = await at('owners').engine.change(want);
    expect(plan.canStart).toBe(false);
    expect(plan.ready).toMatch(/\.$/);
    expect(plan.ready.length).toBeGreaterThan(8);
    expect(plan.who.every((w) => w.text.length > 5)).toBe(true);
    expect(plan.rows.length).toBeGreaterThan(1);
    expect(plan.ask).toBeUndefined();
  });
});

describe('small things', () => {
  it('a tick about the login key has its day, and can be taken back', () => {
    const me = at('made');
    const id = cardId(me, 'day-a');
    void me.engine.act({ do: 'card-told', card: id, told: true });
    expect(card(me.engine.view(), 'day-a')?.told).toBe(me.engine.view().changes?.todayText);
    void me.engine.act({ do: 'card-told', card: id, told: false });
    expect(card(me.engine.view(), 'day-a')?.told).toBe('');
  });

  it('keys that were made before become one more owner', () => {
    const me = at('made');
    void me.engine.act({ do: 'open-keys' });
    expect(me.engine.view().owners).toHaveLength(1);
    void me.engine.act({ do: 'open-folder' });
    expect(me.engine.view().choose?.kind).toBe('keys-folder');
    void me.engine.act({ do: 'choose-use', place: '/home/person', names: ['backup', 'ritueel', 'example-club'] });
    expect(me.engine.view().choose).toBeUndefined();
    expect(me.engine.view().changes?.found).toMatchObject({ owner: 'Example Club', folder: '~/backup/ritueel/example-club' });
    void me.engine.act({ do: 'open-keys' });
    expect(me.engine.view().owners.map((o) => o.name)).toEqual(['Person Example', 'Example Club']);
    expect(me.engine.view().changes?.found).toBeUndefined();
  });

  it('a change does not start while another goal is open, or while ritueel is locked', async () => {
    const me = at('made');
    const want = { goal: 'add-card', key: 'me/main' } as const;
    void me.engine.act({ do: 'change', want });
    expect(me.engine.view().goal).toBeUndefined();
    await begin(me, want);
    const { title } = me.goal();
    void me.engine.act({ do: 'change', want: { goal: 'lost-card', card: cardId(me, 'day-a') } });
    expect(me.goal().title).toBe(title);
  });
});
