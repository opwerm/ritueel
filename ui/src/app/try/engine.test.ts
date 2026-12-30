import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { JUMPS, WAIT } from './engine';
import { beginFields, doStep, goTo, person, pinFor, SECRETS, TYPED, WANT, type Person } from './testkit';

// The made-up engine follows the rules that the real one will have: which cards a step needs, what spends a try, what a late
// touch does, what is asked again after a stop, and that nothing typed is ever in a View.

const wait = (milliseconds: number) => vi.advanceTimersByTime(milliseconds);
let me: Person;
beforeEach(() => {
  vi.useFakeTimers();
  me = person();
});
afterEach(() => vi.useRealTimers());
const start = (want = WANT) => void me.engine.act({ do: 'start', want });

describe('the first own GPG key on two root cards and one day-to-day card', () => {
  it('goes through its steps in the order of the lists, to the end', () => {
    start();
    const titles: (string | undefined)[] = [];
    do titles.push(me.title());
    while (doStep(me, wait) && me.engine.view().goal);
    expect(titles).toEqual([
      'Open your old key',
      'Choose one passphrase',
      'Make root-a ready',
      'Make root-b ready',
      'Say yes to this plan',
      'Make the two main keys',
      'Save the files that can end a key',
      'Make day-a ready',
      'Make the keys of day-a',
      'Publish your new keys',
      'Put the root cards away',
    ]);
    const { just, left, owners } = me.engine.view();
    expect(just).toEqual({ made: 'gpg' });
    expect(owners).toHaveLength(1);
    // The cards are away and the keys are sent. What is left has a day of its own.
    expect(left.map((l) => l.kind)).toEqual(['calendar', 'publish', 'old-key-day']);
  });

  it('does not pass a step that asks something', () => {
    start();
    for (let i = 0; i < 3; i++) void me.engine.act({ do: 'next' });
    expect(me.title()).toBe('Open your old key');
    goTo(me, 'Publish your new keys', wait);
    void me.engine.act({ do: 'next' });
    expect(me.title()).toBe('Publish your new keys');
  });

  it('has no typed word in any View, also not after wrong answers and a stop', () => {
    start();
    goTo(me, 'Make the two main keys', wait);
    void me.engine.act({ do: 'stop' });
    me.answer(me.asks('open'), { passphrase: 'not the right words' });
    me.answer(me.asks('open'), { passphrase: TYPED.passphrase });
    me.answer(me.asks('begin'), { ...beginFields(me.asks('begin')), 'pin-root-a': '99999999' });
    goTo(me, 'Publish your new keys', wait);
    expect(me.seen.length).toBeGreaterThan(40);
    const all = JSON.stringify(me.seen);
    for (const secret of [...SECRETS, 'not the right words', '99999999']) expect(all).not.toContain(secret);
  });

  it('gives a new View after each change and the same one in between', () => {
    expect(me.engine.view()).toBe(me.engine.view());
    const before = me.engine.view();
    start();
    expect(me.engine.view()).not.toBe(before);
    expect(before.goal).toBeUndefined();
  });

  it('asks for the name and the address when there is no old key', () => {
    start({ ...WANT, old: false });
    expect(me.title()).toBe('Say whose keys these are');
    goTo(me, 'Make the two main keys', wait);
    expect(me.asks('begin').oldKey).toBe(false);
  });

  it('starts nothing beside a goal', () => {
    start();
    goTo(me, 'Choose one passphrase', wait);
    start({ ...WANT, days: 2 });
    expect(me.title()).toBe('Choose one passphrase');
  });
});

describe('a new card', () => {
  beforeEach(() => {
    start();
    goTo(me, 'Make root-a ready', wait);
  });

  it('says which PIN of which card it wants, and what the card takes', () => {
    me.plugNew();
    expect(me.asks('new-pin').pin).toEqual({ card: 'root-a', which: 'root-card', shortest: 6, longest: 8, triesLeft: 3 });
    goTo(me, 'Make day-a ready', wait);
    me.plugNew();
    expect(me.asks('new-pin').pin).toEqual({ card: 'day-a', which: 'gpg', shortest: 6, longest: 127, triesLeft: 3 });
  });

  it.each([
    ['', 'empty'],
    ['12345', 'short'],
    ['123456789', 'long'],
    ['12345é', 'signs'],
  ])('refuses the PIN "%s" for a root card: %s', (typed, why) => {
    me.plugNew();
    expect(me.answer(me.asks('new-pin'), { 'pin-root-a': typed })).toEqual([{ field: 'pin-root-a', why }]);
    expect(me.goal().now.phase).toBe('pin');
  });

  it('waits while two new cards are plugged in, and takes the one that stays', () => {
    me.controls.oneMoreCard();
    me.controls.oneMoreCard();
    expect(me.goal().now).toMatchObject({ phase: 'plug', freshSeen: 2 });
    expect(me.goal().now.ask).toBeUndefined();
    me.controls.plug(me.engine.view().cards.find((c) => c.plugged)?.id ?? '');
    expect(me.goal().now.phase).toBe('pin');
  });

  it('can be touched too late, and tried again with the same PIN', () => {
    me.plugNew();
    me.answer(me.asks('new-pin'), { 'pin-root-a': pinFor('root-a') });
    wait(WAIT - 1);
    expect(me.goal().now.phase).toBe('touch');
    wait(1);
    expect(me.goal().now).toMatchObject({ phase: 'missed', stop: { why: 'late' } });
    void me.engine.act({ do: 'again' });
    expect(me.goal().now.phase).toBe('touch');
    me.controls.touch(me.goal().now.waits?.id ?? '');
    wait(1500);
    expect(me.title()).toBe('Make root-b ready');
  });

  it('is asked for again when it is unplugged in the middle', () => {
    me.plugNew();
    me.answer(me.asks('new-pin'), { 'pin-root-a': pinFor('root-a') });
    me.controls.plug(me.goal().now.waits?.id ?? '');
    expect(me.goal().now).toMatchObject({ phase: 'plug', stop: { why: 'unplugged', card: 'root-a' } });
    wait(WAIT * 2);
    expect(me.goal().now.phase).toBe('plug');
  });
});

describe('a step with touches', () => {
  beforeEach(() => {
    start();
    goTo(me, 'Make the two main keys', wait);
  });
  const triesOf = () => Object.fromEntries(me.asks('begin').pins.map((p) => [p.card, p.triesLeft]));

  /** Stops and goes on: after that the PINs are asked again. */
  const comeBack = () => {
    void me.engine.act({ do: 'stop' });
    me.answer(me.asks('open'), { passphrase: TYPED.passphrase });
  };

  it('asks no PIN that was typed a moment ago, and asks all again after a stop', () => {
    expect(me.asks('begin')).toMatchObject({ pins: [], oldKey: false });
    comeBack();
    expect(me.asks('begin').pins.map((p) => p.card)).toEqual(['root-a', 'root-b']);
    expect(me.asks('begin').oldKey).toBe(true);
  });

  it('spends no try on a PIN that cannot be right, and none on the other card', () => {
    comeBack();
    const ask = me.asks('begin');
    expect(me.answer(ask, { ...beginFields(ask), 'pin-root-a': '123', 'pin-root-b': '99999999' })).toEqual([{ field: 'pin-root-a', why: 'short' }]);
    comeBack();
    expect(triesOf()).toEqual({ 'root-a': 3, 'root-b': 3 });
  });

  it('counts the wrong tries of one card, and locks it after the third', () => {
    comeBack();
    const ask = me.asks('begin');
    const wrong = { ...beginFields(ask), 'pin-root-b': '99999999' };
    expect(me.answer(ask, wrong)).toEqual([{ field: 'pin-root-b', why: 'wrong', left: 2 }]);
    expect(me.answer(ask, wrong)).toEqual([{ field: 'pin-root-b', why: 'wrong', left: 1 }]);
    comeBack();
    expect(triesOf()).toEqual({ 'root-a': 3, 'root-b': 1 });
    expect(me.answer(me.asks('begin'), wrong)).toEqual([{ field: 'pin-root-b', why: 'locked' }]);
    // A locked card stays locked, also for the right PIN.
    expect(me.answer(me.asks('begin'), beginFields(ask))).toEqual([{ field: 'pin-root-b', why: 'locked' }]);
  });

  it('begins only when no other card is plugged in', () => {
    me.controls.oneMoreCard();
    expect(me.goal().now).toMatchObject({ phase: 'cards', missing: [], extra: [''] });
    me.controls.plug(me.engine.view().cards.find((c) => !c.name && c.plugged)?.id ?? '');
    expect(me.goal().now.phase).toBe('ready');
  });

  it('starts again from its first touch when a card is unplugged or a touch is late', () => {
    me.answer(me.asks('begin'), {});
    for (let i = 0; i < 6; i++) me.controls.touch(me.goal().now.waits?.id ?? '');
    expect(me.goal().now).toMatchObject({ phase: 'run', touched: 6, waits: { name: 'root-b' } });
    me.plugCard('root-a');
    expect(me.goal().now).toMatchObject({ phase: 'missed', stop: { why: 'unplugged', card: 'root-a' } });
    void me.engine.act({ do: 'again' });
    expect(me.goal().now).toMatchObject({ phase: 'cards', missing: ['root-a'] });
    me.plugCard('root-a');
    me.answer(me.asks('begin'), {});
    expect(me.goal().now).toMatchObject({ phase: 'run', touched: 0 });
    wait(WAIT);
    expect(me.goal().now).toMatchObject({ phase: 'missed', stop: { why: 'late' } });
    void me.engine.act({ do: 'again' });
    expect(me.goal().now).toMatchObject({ phase: 'run', touched: 0 });
  });

  it('says so when the other card is touched, and does not count it', () => {
    me.answer(me.asks('begin'), {});
    const other = me.engine.view().cards.find((c) => c.name === 'root-b')?.id ?? '';
    me.controls.touch(other);
    expect(me.goal().now).toMatchObject({ phase: 'run', touched: 0, touchedOther: 'root-b' });
  });
});

describe('stopping and going on', () => {
  it('keeps nothing before there is a passphrase', () => {
    start();
    goTo(me, 'Choose one passphrase', wait);
    void me.engine.act({ do: 'stop' });
    expect(me.goal()).toMatchObject({ open: false, at: 0 });
    expect(me.goal().now.ask).toBeUndefined();
    void me.engine.act({ do: 'continue' });
    expect(me.title()).toBe('Open your old key');
  });

  it('goes on at the same step, and only with the right passphrase', () => {
    start();
    goTo(me, 'Make root-b ready', wait);
    void me.engine.act({ do: 'stop' });
    void me.engine.act({ do: 'continue' });
    expect(me.goal().open).toBe(false);
    expect(me.answer(me.asks('open'), { passphrase: 'other words' })).toEqual([{ field: 'passphrase', why: 'wrong' }]);
    expect(me.goal().open).toBe(false);
    expect(me.answer(me.asks('open'), { passphrase: TYPED.passphrase })).toEqual([]);
    expect(me.goal().open).toBe(true);
    expect(me.title()).toBe('Make root-b ready');
  });

  it('counts a step that was just finished, and lets no timer go on after a stop', () => {
    start();
    goTo(me, 'Save the files that can end a key', wait);
    void me.engine.act({ do: 'save-files' });
    void me.engine.act({ do: 'stop' });
    expect(me.title()).toBe('Make day-a ready');
    wait(60_000);
    expect(me.title()).toBe('Make day-a ready');
    expect(me.goal().open).toBe(false);
  });
});

describe('the answers', () => {
  it('are refused when their form is wrong', () => {
    start();
    expect(me.answer(me.asks('old-key'), {})).toEqual([{ field: 'old-passphrase', why: 'empty' }]);
    void me.engine.act({ do: 'old-key-from', from: 'file' });
    expect(me.answer(me.asks('old-key'), {}).map((p) => p.field)).toEqual(['file', 'old-passphrase']);
    void me.engine.act({ do: 'old-key-from', from: 'gpg' });
    goTo(me, 'Choose one passphrase', wait);
    expect(me.answer(me.asks('new-passphrase'), { passphrase: 'short' })).toEqual([{ field: 'passphrase', why: 'short' }]);
    expect(me.answer(me.asks('new-passphrase'), { passphrase: TYPED.passphrase, 'passphrase-again': 'x' })).toEqual([{ field: 'passphrase-again', why: 'not-same' }]);
    goTo(me, 'Say yes to this plan', wait);
    expect(me.answer(me.asks('yes'), { 'yes-name': 'yes' })).toEqual([{ field: 'yes-name', why: 'other-name' }]);
  });

  it('do nothing when their question is not on the screen any more', () => {
    start();
    const old = me.asks('old-key');
    goTo(me, 'Make root-a ready', wait);
    expect(me.answer(old, { 'old-passphrase': 'x' })).toEqual([]);
    expect(me.title()).toBe('Make root-a ready');
  });

  it('take the old key from a file, and ask whether it is the right one', () => {
    start();
    void me.engine.act({ do: 'old-key-from', from: 'file' });
    void me.engine.act({ do: 'old-key-file' });
    me.answer(me.asks('old-key'), { 'old-passphrase': TYPED.old });
    expect(me.goal().now.oldKey?.opened?.name).toBe('Person Example');
    expect(me.title()).toBe('Open your old key');
    void me.engine.act({ do: 'next' });
    expect(me.title()).toBe('Choose one passphrase');
  });
});

describe('the cards', () => {
  it('stand in one order: root cards, day-to-day cards, and a card without a name last', () => {
    start();
    goTo(me, 'Make root-a ready', wait);
    // The card that becomes root-a is not the first one of the world.
    me.controls.oneMoreCard();
    me.controls.oneMoreCard();
    me.controls.plug(me.engine.view().cards.find((c) => c.plugged)?.id ?? '');
    goTo(me, 'Make day-a ready', wait);
    expect(me.engine.view().cards.map((c) => c.name).filter(Boolean)).toEqual(['root-a', 'root-b']);
    expect(me.engine.view().cards.at(-1)?.name).toBe('');
    goTo(me, 'Publish your new keys', wait);
    expect(me.engine.view().cards.map((c) => c.name).filter(Boolean)).toEqual(['root-a', 'root-b', 'day-a']);
  });
});

describe('the places to jump to', () => {
  it.each(JUMPS.map((j) => [j.title, j.id]))('%s', (_, id) => {
    start();
    me.controls.jump(id);
    const view = me.engine.view();
    if (id === 'start') expect(view).toMatchObject({ owners: [], left: [] });
    else expect(view.goal ?? view.owners[0]).toBeDefined();
  });

  it('show a goal that was stopped three weeks ago, and it goes on', () => {
    me.controls.jump('stopped');
    expect(me.goal()).toMatchObject({ open: false, stopped: '8 Dec 2026' });
    me.answer(me.asks('open'), { passphrase: TYPED.passphrase });
    expect(me.goal().now).toMatchObject({ phase: 'cards', missing: ['root-a', 'root-b'] });
    me.plugCard('root-a');
    me.plugCard('root-b');
    expect(me.asks('begin').pins).toHaveLength(2);
  });

  it('show the keys, with and without something left to do', () => {
    me.controls.jump('left');
    expect(me.engine.view().left.map((l) => l.kind)).toEqual(['card-place', 'card-place', 'calendar']);
    void me.engine.act({ do: 'card-placed', card: 'root-a' });
    void me.engine.act({ do: 'card-placed', card: 'root-b' });
    void me.engine.act({ do: 'save-calendar' });
    expect(me.engine.view().left).toEqual([]);
  });
});
