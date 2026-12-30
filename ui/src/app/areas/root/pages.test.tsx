import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import type { Preview, View, Want } from '../../engine/types';
import { Result } from '../../screens/Make';
import { drawn, safePages, wordsOf, type Walked } from '../../testkit';
import { createTryEngine } from '../../try/engine';
import { doRootStep, ROOT_WANT } from '../../try/parts/root.testkit';
import { person } from '../../try/testkit';
import { pairIn } from './Choices';
import { Sheet } from './Sheet';
import { Sign } from './Sign';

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
const sheetOf = (view: View) => <Sheet rest={[view.owners[0]?.id ?? '', 'root']} />;

beforeAll(async () => {
  vi.useFakeTimers();
  const wait = (milliseconds: number) => vi.advanceTimersByTime(milliseconds);
  for (const want of [ROOT_WANT, { ...ROOT_WANT, place: 'cloud' }, { ...ROOT_WANT, place: 'file' }] satisfies Want[]) {
    const me = person();
    void me.engine.act({ do: 'start', want });
    while (me.engine.view().goal) {
      const { kind } = me.goal().steps[me.goal().at] ?? {};
      if (kind === 'root-account') void me.engine.act({ do: 'root-account', answer: 'show-another' });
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
        const view = me.engine.view();
        pages.push({ name: 'the sheet, one card is not in its place', view, page: sheetOf(view) });
      } else if (!doRootStep(me, wait)) break;
    }
    views.push(...me.seen);
    previews.push({ want, preview: await createTryEngine().engine.preview(want) });
  }
  for (const jump of HOMES) {
    const view = homeAfter(jump);
    views.push(view);
    pages.push({ name: `the sheet after ${jump}`, view, page: sheetOf(view) });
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
    for (const state of ['root-name form', 'root-account form', 'root-make work', 'root-make done', 'root-certificate form', 'root-certificate done', 'root-away form', 'touch missed', 'files done']) {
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
    expect(first).toContain('href="#/root/me/root"');
    const sheet = wordsOf(drawn(view, sheetOf(view)));
    for (const words of [title, lives, '“Example Lab Root”', 'saved in Folder Documents/keys', 'Renew for a year', 'Make a new root key']) expect(sheet).toContain(words);
    expect(sheet.includes('root-a is lost or stolen')).toBe(lives.startsWith('on'));
  });

  it('a sheet without a root says that the page is not there', () => {
    expect(wordsOf(drawn(homeAfter('made'), <Sheet rest={['me', 'root']} />))).toContain('This page is not here yet.');
    expect(wordsOf(drawn(homeAfter('root-cards'), <Sheet rest={[]} />))).toContain('This page is not here yet.');
  });

  it('signing an intermediate says that it is not part of the app yet', () => {
    expect(wordsOf(drawn(homeAfter('root-cards'), <Sign />))).toContain('This page is not part of the app yet.');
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
