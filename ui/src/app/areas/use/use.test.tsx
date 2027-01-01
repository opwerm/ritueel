import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { View } from '../../engine/types';
import { GUIDE_FILES, isOnline } from '../../lib/links';
import { drawn, safePages, wordsOf, type Walked } from '../../testkit';
import { doStep, goTo, person, type Person } from '../../try/testkit';
import { at, cardId } from '../changes/testkit';
import { CardPage } from '../changes/CardPage';
import { UsePage } from './Use';

const TITLE = 'Use day-a on this computer';
const wait = (milliseconds: number) => vi.advanceTimersByTime(milliseconds);
const left = (view: View) => view.left.map((l) => l.kind);

/** A person in the first goal, at its page "Use day-a on this computer". */
function atUse(): Person {
  vi.useFakeTimers();
  const me = person();
  me.controls.jump('day');
  goTo(me, TITLE, wait);
  return me;
}
const finish = (me: Person) => {
  while (doStep(me, wait));
};

afterEach(() => {
  vi.useRealTimers();
});

describe('Use day-a on this computer', () => {
  it('is the last part of the first key, before the root cards go away', () => {
    const me = atUse();
    const titles = me.goal().steps.map((s) => s.title);
    expect(titles.slice(titles.indexOf(TITLE) - 1)).toEqual([expect.stringMatching(/publish/i), TITLE, 'Put the root cards away']);
    expect(me.goal().steps[me.goal().at]).toMatchObject({ kind: 'use-card', card: 'day-a' });
  });

  it('gives the commands of the guides as a file, names the guides and changes nothing', () => {
    const me = atUse();
    const before = wordsOf(drawn(me.engine.view()));
    for (const said of [
      'gpg --import',
      'gpg --card-status',
      'Sign git commits and tags',
      'Log in with SSH and a key on a card',
      'Sign a release with a key on a card',
      'ritueel.id/guides/openpgp-sign-git/',
      'ritueel.id/guides/openpgp-ssh-authentication/',
      'ritueel.id/guides/openpgp-sign-releases/',
      'person@example.org',
      'Save as a text file',
    ])
      expect(before).toContain(said);
    expect(before).not.toContain('Copy');

    void me.engine.act({ do: 'use-save', card: 'day-a' });
    const card = me.engine.view().cards.find((c) => c.name === 'day-a');
    expect(card?.use?.saved?.files).toHaveLength(2);
    expect(me.title()).toBe(TITLE);
  });

  it('asks nothing more when the person says that it is done', () => {
    const me = atUse();
    void me.engine.act({ do: 'card-used', card: 'day-a' });
    expect(me.title()).toBe('Put the root cards away');
    finish(me);
    expect(left(me.engine.view())).not.toContain('use-card');
  });

  it('says on the next page that nothing was saved, and where the page is, when done with no file', () => {
    const me = atUse();
    void me.engine.act({ do: 'card-used', card: 'day-a' });
    const said = wordsOf(drawn(me.engine.view()));
    expect(said).toContain('were not saved as a file');
    expect(said).toContain('Use it on this computer');
  });

  it('says nothing of it after a saved file, or after “Later”', () => {
    const saved = atUse();
    void saved.engine.act({ do: 'use-save', card: 'day-a' });
    void saved.engine.act({ do: 'card-used', card: 'day-a' });
    const later = atUse();
    void later.engine.act({ do: 'card-use-later', card: 'day-a' });
    for (const me of [saved, later]) expect(wordsOf(drawn(me.engine.view()))).not.toContain('were not saved as a file');
  });

  it('stays as a thing left when the person leaves it for later, until they tick it', () => {
    const me = atUse();
    void me.engine.act({ do: 'card-use-later', card: 'day-a' });
    finish(me);
    expect(me.engine.view().left[0]).toEqual({ kind: 'use-card', card: 'day-a' });
    expect(wordsOf(drawn(me.engine.view()))).toContain('Use day-a on this computer');
    void me.engine.act({ do: 'card-used', card: 'day-a' });
    expect(left(me.engine.view())).not.toContain('use-card');
  });

  it('names a guide that the site has no page for by its file, with the title that the file has', () => {
    for (const [slug, title] of Object.entries(GUIDE_FILES)) {
      expect(isOnline({ page: 'guide', slug }), slug).toBe(false);
      const file = readFileSync(fileURLToPath(new URL(`../../../../../docs/guides/${slug}.md`, import.meta.url)), 'utf8');
      expect(file.replaceAll("'", '’'), slug).toContain(`title: ${title}\n`);
    }
  });

  it('is an action on the page of the day-to-day card', () => {
    const me = at('made');
    const view = me.engine.view();
    const id = cardId(me, 'day-a');
    expect(wordsOf(drawn(view, <CardPage rest={[id]} />))).toContain('Use it on this computer');
    expect(wordsOf(drawn(view, <CardPage rest={[cardId(me, 'root-a')]} />))).not.toContain('Use it on this computer');
  });
});

safePages('Use this computer', (): Walked => {
  const me = atUse();
  const views = [me.engine.view()];
  void me.engine.act({ do: 'use-save', card: 'day-a' });
  views.push(me.engine.view());
  void me.engine.act({ do: 'card-use-later', card: 'day-a' });
  finish(me);
  views.push(me.engine.view());
  vi.useRealTimers();
  // The page finds its card by name, so it gets the marked name.
  return { views, pages: [{ name: 'use day-a', view: me.engine.view(), page: (marked) => <UsePage rest={[marked({ name: 'day-a' }).name]} /> }] };
});
