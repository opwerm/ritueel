import { describe, expect, it, vi } from 'vitest';
import type { ChangesPreview, ChangesWant } from '../../engine/changes';
import type { View } from '../../engine/types';
import { drawn, safePages, wordsOf, type Walked } from '../../testkit';
import { CardPage } from './CardPage';
import { readDay } from './day';
import { GoalPlan, KeyResult } from './Goal';
import { KeyPage } from './KeyPage';
import { AddPage, FilesPage, FolderOffPage, OpenPage, PractisePage } from './pages';
import { at, begin, cardId, doChange, endFields } from './testkit';

const JUMPS = ['made', 'owners', 'brought', 'beside', 'due', 'lost-after', 'no-day', 'in-file'];
const viewAt = (jump: string) => at(jump).engine.view();

/** Every page of the area in one state of the world, with the keys and the cards of that state. */
async function pagesOf(jump: string): Promise<NonNullable<Walked['pages']>> {
  const me = at(jump);
  void me.engine.act({ do: 'open-folder' });
  const view = me.engine.view();
  const pages: NonNullable<Walked['pages']> = [
    { name: `${jump} files`, view, page: <FilesPage /> },
    { name: `${jump} open`, view, page: <OpenPage /> },
    { name: `${jump} add`, view, page: <AddPage rest={['me', 'gpg']} /> },
  ];
  for (const { id } of view.cards) pages.push({ name: `${jump} card ${id}`, view, page: <CardPage rest={[id]} /> });
  const plan = async (want: ChangesWant) => {
    const preview = await me.engine.change(want);
    const name = `${jump} ${JSON.stringify(want)}`;
    const drawPlan = (marked: <X>(value: X) => X) => <GoalPlan want={want} back="#/keys" day={{ to: '#/keys', chosen: false }} preview={marked<ChangesPreview>(preview)} />;
    pages.push({ name, view, page: drawPlan });
    if (preview.result) pages.push({ name: `${name} result`, view, page: (marked) => <KeyResult next="#/keys" back="#/keys" preview={marked<ChangesPreview>(preview)} /> });
  };
  for (const key of view.changes?.keys ?? []) {
    const [owner = '', tile = ''] = key.id.split('/');
    pages.push({ name: `${jump} key ${key.id}`, view, page: <KeyPage rest={[owner, tile]} /> });
    if (key.kind === 'top') {
      await plan({ goal: 'renew', key: key.id });
      if (key.way === 'gpg') await plan({ goal: 'add-card', key: key.id });
    }
    for (const { place, account } of key.places) await plan({ goal: 'replace', key: key.id, place, account });
    if (key.kind === 'old' || key.kind === 'brought') {
      pages.push({ name: `${jump} day ${key.id}`, view, page: <KeyPage rest={[owner, tile, 'day']} /> });
      await plan({ goal: 'end', key: key.id });
    }
    if (key.kind === 'sign' || key.kind === 'service') await plan({ goal: 'stolen', key: key.id });
  }
  for (const card of view.changes?.cards ?? []) {
    if (card.lost) await plan({ goal: 'lost-card', card: card.id });
    if (card.lacks) await plan({ goal: 'card-up', card: card.id });
  }
  for (const way of ['gpg', 'root', 'software'] as const) await plan({ goal: 'practise', way });
  return pages;
}

/** Each goal that can be played, with a wrong name, a late touch and an unplugged card. */
async function steps(): Promise<View[]> {
  vi.useFakeTimers();
  const wait = (milliseconds: number) => vi.advanceTimersByTime(milliseconds);
  const views: View[] = [];
  const goals: [jump: string, want: (id: (name: string) => string) => ChangesWant, cardNow?: boolean][] = [
    ['made', (id) => ({ goal: 'lost-card', card: id('day-a') })],
    ['made', (id) => ({ goal: 'lost-card', card: id('day-a') }), false],
    ['in-file', (id) => ({ goal: 'lost-card', card: id('day-b') })],
    ['made', (id) => ({ goal: 'lost-card', card: id('root-a') })],
    ['owners', (id) => ({ goal: 'lost-card', card: id('root-a') })],
    ['owners', (id) => ({ goal: 'lost-card', card: id('root-c') })],
    ['made', () => ({ goal: 'add-card', key: 'me/main' })],
    ['made', () => ({ goal: 'replace', key: 'me/main', place: 'cards' })],
    ['made', () => ({ goal: 'replace', key: 'me/main', place: 'file' })],
    ['in-file', () => ({ goal: 'replace', key: 'me/main', place: 'cards' })],
    ['due', () => ({ goal: 'end', key: 'me/old' })],
    ['brought', () => ({ goal: 'end', key: 'me/brought' })],
  ];
  for (const [jump, want, cardNow] of goals) {
    const me = at(jump);
    me.seen.length = 0;
    await begin(me, want((name) => cardId(me, name)));
    for (let i = 0; i < 40 && me.engine.view().goal; i++) {
      const step = me.goal().steps[me.goal().at];
      if (step?.kind === 'touch') {
        for (const name of me.goal().now.missing ?? []) me.plugCard(name);
        for (const name of me.goal().now.extra ?? []) me.plugCard(name);
        const { ask } = me.goal().now;
        if (ask?.kind === 'end') me.answer(ask, endFields(ask, 'no'));
      }
      if (!doChange(me, wait, cardNow)) break;
    }
    views.push(...me.seen);
  }
  vi.useRealTimers();
  return views;
}

safePages('keys and cards that exist', async () => ({
  views: [...(await steps()), ...JUMPS.map(viewAt)],
  pages: (await Promise.all(JUMPS.map(pagesOf))).flat(),
}));

describe('the pages', () => {
  const words = (jump: string, page: React.ReactElement) => wordsOf(drawn(viewAt(jump), page));

  it('the sheet of a main key shows renewing, both cards, the public key, and each place for a new key', () => {
    const text = words('made', <KeyPage rest={['me', 'main']} />);
    for (const want of ['Your main key.', 'Renew for a year', 'root-a is lost or stolen', 'root-b is lost or stolen', 'choose the key servers', 'Make a new main key', 'On two new cards', 'In a cloud key service', 'In a locked file']) {
      expect(text).toContain(want);
    }
  });
  it('the sheet of a certificate root leads to signing an intermediate', () => {
    expect(drawn(viewAt('owners'), <KeyPage rest={['lab', 'root-main']} />)).toContain('href="#/sign/lab/root"');
  });
  it('while an old key is valid, no other new key is offered', () => {
    const text = words('beside', <KeyPage rest={['me', 'main']} />);
    expect(text).toContain('Your old main key is still valid.');
    expect(text).not.toContain('Make a new main key');
  });
  it('the sheet of a shared root card names its owners, and the PIN is for the root keys only', () => {
    const me = at('owners');
    const text = wordsOf(drawn(me.engine.view(), <CardPage rest={[cardId(me, 'root-a')]} />));
    expect(text).toContain('all three keys on it, of Person Example and Example Lab');
    expect(text).toContain('One PIN for all root keys on this card: 6 to 8 characters.');
  });
  it('a lost card offers nothing any more', () => {
    const me = at('lost-after');
    const text = wordsOf(drawn(me.engine.view(), <CardPage rest={[cardId(me, 'root-a')]} />));
    expect(text).toContain('no valid key');
    expect(text).not.toContain('What do you want to do?');
  });
  it('an address that is old says so and does not break', () => {
    expect(words('made', <KeyPage rest={['nobody', 'main']} />)).toContain('This key is not here any more.');
    expect(words('made', <CardPage rest={['nothing']} />)).toContain('This card is not here any more.');
    expect(words('made', <KeyPage rest={['me', 'main', 'end']} />)).toContain('Your main key.');
    expect(words('made', <AddPage rest={['me', 'software']} />)).toContain('not part of the app yet');
    expect(words('made', <PractisePage rest={['toString']} />)).toContain('This is what we will do.');
  });
});

describe('the day to end a key', () => {
  const today = { year: 2026, month: 12, day: 29 };
  it('is read as typed', () => {
    expect(readDay({ day: ' 1', month: '3', year: '2027' }, today)).toEqual({ year: 2027, month: 3, day: 1 });
    expect(readDay({ day: '29', month: '2', year: '2028' }, today)).toEqual({ year: 2028, month: 2, day: 29 });
  });
  it.each([
    [{ day: '', month: '', year: '' }, 'day', 'Give the day, the month and the year.'],
    [{ day: '1e', month: '3', year: '2027' }, 'day', 'Give the day, the month and the year.'],
    [{ day: '1', month: '', year: '2027' }, 'month', 'Give the day, the month and the year.'],
    [{ day: '1', month: '3', year: '' }, 'year', 'Give the day, the month and the year.'],
    [{ day: '30', month: '2', year: '2027' }, 'day', 'Feb 2027 has no day 30.'],
    [{ day: '29', month: '12', year: '2026' }, 'day', 'Choose a day after today.'],
  ])('%o is refused', (typed, field, text) => {
    expect(readDay(typed, today)).toEqual({ field, text });
  });
});

describe('taking a folder off the list', () => {
  const made = viewAt('made');
  const path = '/home/person/keys';
  const withFolder = (off?: NonNullable<View['changes']>['off'], canGo = true): View => ({
    ...made,
    changes: { ...made.changes!, folders: [{ owner: 'Person Example', path, ...(canGo && { off: true }) }], off },
  });
  const page = (view: View, element: React.ReactElement) => wordsOf(drawn(view, element));
  const facts = { owner: 'Person Example', path, lines: ['After this, ritueel no longer knows the keys in this folder.'] };

  it('is offered on the page of the files, only for a folder that can go', () => {
    expect(page(withFolder(), <FilesPage />)).toContain('Take this folder off the list');
    expect(page(withFolder(undefined, false), <FilesPage />)).not.toContain('Take this folder off the list');
  });
  it('does not say of a whole folder that it is locked', () => {
    expect(page(withFolder(), <FilesPage />)).not.toContain('locked with your passphrase');
  });
  it('says what follows before the button', () => {
    const text = page(withFolder(facts), <FolderOffPage />);
    expect(text).toContain('no longer knows the keys');
    expect(text).toContain('You say yes on the next page');
  });
  it('has no button when it cannot be done, and none after it was done', () => {
    const refused = drawn(withFolder({ ...facts, why: 'A plan that you did not finish uses this folder.' }), <FolderOffPage />);
    expect(refused).not.toContain('<button');
    const done = drawn(withFolder({ ...facts, done: ['Nothing was deleted.'] }), <FolderOffPage />);
    expect(done).toContain('The folder is off the list.');
    expect(done).not.toContain('<button');
  });
});
