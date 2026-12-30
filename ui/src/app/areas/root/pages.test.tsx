import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import type { Preview, View, Want } from '../../engine/types';
import { Keys } from '../../screens/Keys';
import { Result } from '../../screens/Make';
import { drawn, safePages, wordsOf, type Walked } from '../../testkit';
import { createTryEngine } from '../../try/engine';
import { doRootStep, ROOT_WANT } from '../../try/parts/root.testkit';
import { person } from '../../try/testkit';
import { KeyPage } from '../changes/KeyPage';
import { pairIn } from './Choices';
import { root } from './index';

// Every page of a certificate root, from the walks through all its places, with the mistakes that change a page.

const HOMES = ['root-cards', 'root-both', 'root-cloud', 'root-file'];
const views: View[] = [];
const previews: { want: Want; preview: Preview }[] = [];
const pages: NonNullable<Walked['pages']> = [];

const homeAfter = (jump: string): View => {
  const me = person();
  me.controls.jump(jump);
  return me.engine.view();
};
/** The sheet of the root is the one of the area "changes". */
const sheet = <KeyPage rest={['me', 'root-main']} />;

beforeAll(async () => {
  vi.useFakeTimers();
  const wait = (milliseconds: number) => vi.advanceTimersByTime(milliseconds);
  for (const want of [ROOT_WANT, { ...ROOT_WANT, place: 'cloud' }, { ...ROOT_WANT, place: 'file' }] satisfies Want[]) {
    const me = person();
    void me.engine.act({ do: 'start', want });
    while (me.engine.view().goal) {
      const { kind } = me.goal().steps[me.goal().at] ?? {};
      if (kind === 'cloud-account') void me.engine.act({ do: 'account-other' });
      if (kind === 'root-certificate') void me.engine.act({ do: 'root-certificate-place' });
      if (kind === 'touch') {
        me.answer(me.asks('begin'), {});
        me.controls.timeRunsOut();
        void me.engine.act({ do: 'again' });
      }
      if (kind === 'touch' || kind === 'root-make' || kind === 'root-away') {
        void me.engine.act({ do: 'stop' });
        me.answer(me.asks('open'), { passphrase: 'made up words only here' });
      }
      if (kind === 'root-away' && want.place === 'cards') {
        // One card is not put away yet: "Left to do" says it.
        void me.engine.act({ do: 'root-away', there: ['root-a'] });
        pages.push({ name: 'the sheet, one card is not in its place', view: me.engine.view(), page: sheet });
      } else if (!doRootStep(me, wait)) break;
    }
    views.push(...me.seen);
    previews.push({ want, preview: await createTryEngine().engine.preview(want) });
  }
  for (const jump of HOMES) {
    const view = homeAfter(jump);
    views.push(view);
    pages.push({ name: `the sheet after ${jump}`, view, page: sheet });
    // Home right after the goal, with the file for the calendar saved or not.
    for (const calendar of [undefined, true]) pages.push({ name: `Home, the root of ${jump} was made now`, view: { ...view, left: [], just: { made: 'root', calendar } }, page: <Keys /> });
  }
  const later = createTryEngine();
  later.controls.jump('made');
  for (const newCards of [false, true]) {
    const want = { ...ROOT_WANT, newCards };
    previews.push({ want, preview: await later.engine.preview(want) });
  }
});
afterAll(() => vi.useRealTimers());

describe('the walk through a certificate root', () => {
  it('meets every kind of step of the area, in every state', () => {
    const met = new Set(views.flatMap((v) => (v.goal?.open ? [`${v.goal.steps[v.goal.at]?.kind} ${v.goal.now.phase}`] : [])));
    for (const state of ['root-name form', 'cloud-account form','root-make work', 'root-make done', 'root-certificate form', 'root-certificate done', 'root-away form', 'touch missed', 'files done']) {
      expect(met, state).toContain(state);
    }
  });
});

safePages('a certificate root', () => ({ views, previews, pages }));

describe('the words of a certificate root', () => {
  it.each([
    ['root-cards', 'Your root is in order.', 'Your root keys.', 'on the root cards root-a and root-b'],
    ['root-both', 'Your keys are in order.', 'Your root keys.', 'on the root cards root-a and root-b'],
    ['root-cloud', 'Your root is in order.', 'Your root key.', 'in a cloud key service'],
    ['root-file', 'Your root is in order.', 'Your root key.', 'in a locked file on this computer'],
  ])('%s: Home and the sheet', (jump, home, title, lives) => {
    const view = homeAfter(jump);
    const first = drawn(view);
    expect(wordsOf(first)).toContain(home);
    expect(wordsOf(first)).toContain('Sign an intermediate');
    expect(first).toContain('href="#/key/me/root-main"');
    const says = wordsOf(drawn(view, sheet));
    for (const words of [title, lives, '“Example Lab Root”', 'saved in Folder Documents/keys', 'Sign an intermediate', 'Renew for a year']) expect(says).toContain(words);
    expect(says.includes('root-a is lost or stolen')).toBe(lives.startsWith('on'));
  });

  it('Home right after the goal says what was made, what was saved, and what comes next', () => {
    const view = homeAfter('root-cards');
    const after = (just: View['just']) => wordsOf(drawn({ ...view, just }));
    expect(after({ made: 'root', calendar: true })).toMatch(/Your root is made\..*Saved: ritueel-dates\.ics.*Next: sign an intermediate\./);
    expect(after({ made: 'root' })).not.toContain('Saved:');
    expect(after(undefined)).toContain('Your root is in order.');
  });

  it('a sheet without a root says that the key is not there', () => {
    expect(wordsOf(drawn(homeAfter('made'), sheet))).toContain('This key is not here any more.');
  });

  it('signing an intermediate says that it is not part of the app yet', () => {
    const { sign: Sign } = root.pages ?? {};
    expect(Sign && wordsOf(drawn(homeAfter('root-cards'), <Sign rest={['me', 'root']} />))).toContain('This page is not part of the app yet.');
  });

  it('two cards that exist are offered only when there are two', async () => {
    const result = (view: View, want: Want) => wordsOf(drawn(view, <Result want={want} change={() => undefined} preview={undefined} />));
    expect(pairIn(homeAfter('made'))).toEqual(['root-a', 'root-b']);
    expect(result(homeAfter('made'), ROOT_WANT)).toContain('Use root-a and root-b');
    expect(result(homeAfter('made'), ROOT_WANT)).toContain('One PIN for all root keys on this card');
    expect(result(homeAfter('made'), { ...ROOT_WANT, place: 'file' })).not.toContain('Which cards');
    expect(result(homeAfter('start'), ROOT_WANT)).not.toContain('Which cards');
  });
});
