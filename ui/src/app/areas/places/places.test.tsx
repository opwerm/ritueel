import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import type { Preview, View, Want } from '../../engine/types';
import { drawn, safePages, wordsOf } from '../../testkit';
import { createTryEngine } from '../../try/engine';
import { person, WANT, type Person } from '../../try/testkit';
import { doPlaceStep, goToPlace, SOFTWARE, SOFTWARE_WANTS } from './testkit';

// The pages of keys that live in no card, and of the GPG key for software. safePages draws every View of the walks below
// again with marked strings.

const wait = (milliseconds: number) => vi.advanceTimersByTime(milliseconds);
beforeAll(() => void vi.useFakeTimers());
afterAll(() => void vi.useRealTimers());

const GPG_WANTS: Want[] = (['cloud', 'file'] as const).flatMap((place) => [true, false].map((old) => ({ ...WANT, place, old, cloudSign: true })));
const USES = ['software-use', 'cloud-sign'];

async function walk() {
  vi.useFakeTimers();
  const views: View[] = [];
  const previews: { want: Want; preview: Preview }[] = [];
  for (const want of [...GPG_WANTS, ...SOFTWARE_WANTS]) {
    const me = person();
    previews.push({ want, preview: await me.engine.preview(want) });
    void me.engine.act({ do: 'start', want });
    for (let i = 0; i < 40 && me.engine.view().goal; i++) {
      // The other account, and a stop in the middle of what ritueel does by itself.
      void me.engine.act({ do: 'account-other' });
      if (me.goal().now.phase === 'work') {
        void me.engine.act({ do: 'stop' });
        me.answer(me.asks('open'), { passphrase: 'made up words only here' });
      }
      if (!doPlaceStep(me, wait)) break;
    }
    views.push(...me.seen);
  }
  for (const id of [...USES, 'cloud-made', 'file-made', 'software-made', 'both-made']) {
    const me = person();
    me.controls.jump(id);
    views.push(me.engine.view());
  }
  const later = createTryEngine();
  later.controls.jump('made');
  for (const newCards of [true, false]) previews.push({ want: { ...SOFTWARE, newCards }, preview: await later.engine.preview({ ...SOFTWARE, newCards }) });
  return { views, previews };
}
safePages('keys in the cloud, in a locked file, and for software', walk);

describe('the words', () => {
  let me: Person;
  /** The words of the step with this title, for this want. */
  const words = (want: Want, title: string) => {
    me = person();
    void me.engine.act({ do: 'start', want });
    goToPlace(me, title, wait);
    return wordsOf(drawn(me.engine.view())).replace(/\s+/g, ' ');
  };
  const now = () => wordsOf(drawn(me.engine.view())).replace(/\s+/g, ' ');
  const cloud: Want = { ...SOFTWARE, place: 'cloud' };

  it('the account of a signing key: ritueel never says that it checked the rules', () => {
    const own = words(cloud, 'Check the account of sign-a');
    expect(own).toContain('ritueel does not read the rules of a role.');
    expect(own).toContain('only example-org/example-tool, release.yaml, at a release tag can take release-signer, and no person; and that no role of this account can use your main key, which is in another account');
    expect(own).not.toMatch(/ritueel (has )?checked/);
    expect(words({ ...cloud, sharedAccount: true }, 'Check the account of sign-a')).toContain('the account of your main key');
    expect(now()).toContain('and that release-signer cannot use your main key, which is in this account too');
    expect(words({ ...SOFTWARE, place: 'file' }, 'Check the account of sign-a')).not.toContain('use your main key');
  });

  it('a step without a card says so, and what it did', () => {
    expect(words({ ...WANT, place: 'file' }, 'Lock your main key')).toContain('ritueel locks your main key.');
    wait(2000);
    expect(now()).toContain('Only your passphrase opens the file.');
    expect(words(cloud, 'The main key signs for sign-a')).toContain('ritueel does this by itself. You need no card.');
    wait(2000);
    expect(now()).toContain('Whoever trusts your main key can trust sign-a.');
  });

  it('a key beside the cards of a step says what it does there', () => {
    expect(words({ ...WANT, place: 'cloud' }, 'Make the keys of day-a')).toContain('signs in the cloud, no touch needed');
    expect(words({ ...WANT, place: 'file' }, 'Make the keys of day-a')).toContain('signs here, no touch needed');
    expect(words({ ...SOFTWARE, signPlace: 'file' }, 'The main key signs for sign-a')).toContain('made, waits for your main key');
  });

  it('a signing key in AWS KMS says what is made and what it costs before the yes', () => {
    const page = words(SOFTWARE, 'Make the signing key in AWS KMS');
    expect(page).toContain('What happens when you say yes');
    expect(page).toContain('Then only the signing role signs with it');
    expect(page).toContain('USD 1 a month');
    expect(page).toContain('never run against the real AWS KMS');
  });

  it('what a release needs has nothing to copy: only the page of the finished public key gives it out', () => {
    me = person();
    me.controls.jump('software-use');
    const html = drawn(me.engine.view());
    expect(wordsOf(html)).toContain('ritueel does not write it and does not run it');
    expect(html).not.toMatch(/copy/i);
  });

  it('the last step puts the things away, and then the software key is made', () => {
    const keyring = words(SOFTWARE, 'Save the file that checks your releases');
    expect(keyring).toContain('Save the file');
    expect(keyring).toContain('What to publish, and where');
    expect(keyring).not.toContain('This page is not part of the app yet.');
    expect(words({ ...SOFTWARE, place: 'file' }, 'Put the USB sticks away')).toContain('USB stick');
    doPlaceStep(me, wait);
    expect(now()).toContain('Two things are left.');
    void me.engine.act({ do: 'save-calendar' });
    void me.engine.act({ do: 'publish-open', id: 'me/software-main' });
    void me.engine.act({ do: 'publish-look', id: 'me/software-main', at: 'keys.openpgp.org' });
    expect(now()).toContain('Your software key is made.');
  });
});
