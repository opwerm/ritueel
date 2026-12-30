import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { View } from '../engine/types';
import { drawn, safePages, wordsOf } from '../testkit';
import { startSign, goSign, kindOf } from '../try/parts/sign.testkit';
import { DOWNLOADS, STICK } from '../try/parts/choose';
import { goTo, person, type Person } from '../try/testkit';

// The page that chooses a folder or a file, with the made-up folders of "Try it" behind it.

const HOME = '/home/person';
const DOCUMENTS = `${HOME}/Documents`;
const wait = (milliseconds: number) => vi.advanceTimersByTime(milliseconds);
let me: Person;
beforeEach(() => {
  vi.useFakeTimers();
  me = person();
});
afterEach(() => vi.useRealTimers());

const open = (place: string, ...names: string[]) => void me.engine.act({ do: 'choose-open', place, names });
const use = (place: string, ...names: string[]) => void me.engine.act({ do: 'choose-use', place, names });
const choose = () => me.engine.view().choose;
const entries = () => choose()?.folder?.entries.map((e) => (e.folder ? `${e.name}/` : e.name));
const html = () => drawn(me.engine.view());
const words = () => wordsOf(html());
const button = (label: string) => new RegExp(`<button[^>]*>(?:(?!</button>).)*${label}`, 's').exec(html())?.[0];

/** The page that opens the keys that were made before: it needs no goal. */
function keysFolder(): void {
  me.controls.jump('made');
  void me.engine.act({ do: 'open-folder' });
}
async function request(): Promise<void> {
  await startSign(me, 'root-cards');
  goSign(me, 'sluis', wait, 'sign-open');
  void me.engine.act({ do: 'sign-choose' });
}

describe('the page "Choose"', () => {
  it('starts with the places, the sticks first, and says what is chosen and why', () => {
    keysFolder();
    expect(choose()?.places.map((p) => p.name)).toEqual(['SAFE-1', 'SAFE-2', 'vault', 'Desktop', 'Documents', 'Downloads', 'person']);
    expect(words()).toContain('Choose the folder of your keys.');
    expect(words()).toContain('ritueel changes nothing in it.');
    expect(button('Use this folder')).toBeUndefined();
    expect(button('Back')).toBeDefined();
  });

  it('goes into one folder at a time, with the way back', () => {
    keysFolder();
    open(HOME, 'backup');
    expect(entries()).toEqual(['ritueel/']);
    expect(words()).toContain('Places›person›backup');
    open(HOME);
    expect(entries()).toEqual(['backup/']);
    void me.engine.act({ do: 'choose-places' });
    expect(choose()?.folder).toBeUndefined();
  });

  it('shows the files of a folder, and does not let them be chosen', () => {
    keysFolder();
    open(STICK);
    expect(entries()).toEqual(['keys/', 'old/', 'old-key.asc', 'person-2019.asc']);
    expect(html()).not.toContain('aria-pressed');
    expect(button('Use this folder')).not.toContain('disabled');
    use(STICK, 'old-key.asc');
    expect(choose()?.folder?.place).toBe(STICK);
  });

  it('takes a file when a file is wanted, and a folder only opens', () => {
    void me.engine.act({ do: 'start', want: { way: 'gpg', place: 'cards', days: 1, old: true, cloudSign: false } });
    void me.engine.act({ do: 'old-key-from', from: 'file' });
    void me.engine.act({ do: 'old-key-file' });
    open(STICK);
    expect(html()).toContain('aria-pressed="false"');
    expect(button('Use this file')).toContain('disabled');
    use(STICK, 'old');
    expect(me.goal().now.oldKey?.file).toBeUndefined();
    use(STICK, 'old', 'old-key.asc');
    expect(me.goal().now.oldKey?.file).toBe('old-key.asc');
    expect(choose()).toBeUndefined();
  });

  it('keeps "Back" free of a choice', () => {
    keysFolder();
    open(STICK);
    void me.engine.act({ do: 'choose-back' });
    expect(choose()).toBeUndefined();
    expect(me.engine.view().changes?.found).toBeUndefined();
  });

  it('says of an empty folder that it is empty, and that names are not shown', () => {
    keysFolder();
    open('/home/person/Desktop');
    expect(words()).toContain('This folder is empty. You can use it.');
    open('/media/person/SAFE-2');
    expect(words()).toContain('2 names are not shown: links, devices and names that a page cannot show.');
    open(DOCUMENTS, 'scans');
    expect(words()).toContain('This folder has too many names');
  });

  it('says that a folder may not be opened, and stays where it was', () => {
    keysFolder();
    open(DOCUMENTS);
    open(DOCUMENTS, 'private');
    expect(choose()).toMatchObject({ why: 'closed', folder: { names: [] } });
    expect(words()).toContain('That folder may not be opened.');
  });

  it('goes back to the places when the stick is pulled out, and takes nothing from it', () => {
    keysFolder();
    open(STICK, 'keys');
    me.controls.pullStick();
    expect(choose()).toMatchObject({ why: 'gone', folder: undefined });
    expect(choose()?.places.map((p) => p.name)).not.toContain('SAFE-1');
    expect(words()).toContain('That is not there any more.');
    expect(button('Look again')).toBeDefined();
    use(STICK, 'keys');
    expect(me.engine.view().changes?.found).toBeUndefined();
    me.controls.pullStick();
    void me.engine.act({ do: 'choose-places' });
    expect(choose()?.why).toBeUndefined();
    expect(choose()?.places[0]?.name).toBe('SAFE-1');
  });

  it('does not take the other place for a copy', () => {
    void me.engine.act({ do: 'start', want: { way: 'gpg', place: 'cards', days: 1, old: true, cloudSign: false } });
    goTo(me, 'Choose two places for files', wait);
    void me.engine.act({ do: 'change-place', at: 1 });
    expect(choose()).toMatchObject({ kind: 'backup-place', nth: 2 });
    use(STICK);
    expect(choose()?.why).toBe('same');
    expect(words()).toContain('That is the other place already.');
    use(DOCUMENTS, 'keys');
    expect(choose()).toBeUndefined();
    expect(me.goal().now.places).toEqual(['USB stick SAFE-1', 'Folder Documents/keys']);
  });

  it('draws names with strange letters as text, and never as markup', () => {
    keysFolder();
    open('/media/person/SAFE-2');
    expect(words()).toContain('Ćirić 山田 ');
    expect(html()).toContain('&lt;b&gt;notes');
    expect(html()).not.toContain('<b>notes');
  });

  it('has a heading, buttons only, and no field to type in', () => {
    keysFolder();
    open(STICK);
    expect(html()).toContain('<h1');
    // Only the page itself: the bar of "Try it" has a list to jump with.
    expect(html().split('</main>')[0]?.split('<main')[1]).not.toMatch(/<(input|textarea|select)\b/);
  });

  it('a stop and a new step end the choice', async () => {
    await request();
    expect(choose()?.kind).toBe('request');
    void me.engine.act({ do: 'stop' });
    expect(choose()).toBeUndefined();
    expect(kindOf(me)).toBe('sign-open');
  });

  it('a file that is dropped and that no made-up folder has opens the list, with its name', async () => {
    await request();
    void me.engine.act({ do: 'choose-back' });
    void me.engine.act({ do: 'sign-drop', files: ['my-own.csr.pem'] });
    expect(choose()).toMatchObject({ kind: 'request', dropped: ['my-own.csr.pem'] });
    expect(words()).toContain('A dropped file gives ritueel only its name');
    open(DOWNLOADS);
    expect(entries()).toContain('holiday.jpg');
    use(DOWNLOADS, 'holiday.jpg');
    expect(me.goal().now.root?.sign?.refused?.why).toBe('damaged');
  });
});

safePages('the page "Choose"', async () => {
  vi.useFakeTimers();
  me = person();
  const views: View[] = [];
  const see = () => views.push(me.engine.view());
  keysFolder();
  see();
  for (const [place, ...names] of [[STICK], ['/media/person/SAFE-2'], [DOCUMENTS, 'scans'], ['/home/person/Desktop'], [DOCUMENTS, 'private']] as const) {
    open(place as string, ...names);
    see();
  }
  open(STICK);
  me.controls.pullStick();
  see();
  me.controls.pullStick();
  await request();
  void me.engine.act({ do: 'choose-back' });
  void me.engine.act({ do: 'sign-drop', files: ['my-own.csr.pem'] });
  see();
  open(DOWNLOADS);
  see();
  vi.useRealTimers();
  return { views };
});
