import { describe, expect, it } from 'vitest';
import type { Preview, Want } from '../engine/types';
import { parse, withWant, wantIn } from '../lib/route';
import { drawn, wordsOf } from '../testkit';
import { createTryEngine } from '../try/engine';
import { WANT } from '../try/testkit';
import { Result } from './Make';

// "Before you start", on the first page of each goal that makes keys: cards, spares, time, and what happens to an old key.

const engine = createTryEngine().engine;
const page = async (want: Want) => {
  const preview: Preview = await engine.preview(want);
  return wordsOf(drawn(engine.view(), <Result want={want} change={() => undefined} preview={preview} />));
};
const NOT_COPIED = 'Your old key is not copied onto a card. You get a new key with a new fingerprint.';
const VOUCHES = 'Your old key tells everybody that the new one is yours.';

describe('Before you start', () => {
  it('says for a GPG key three cards now, five with spares, the time and what happens to the old key', async () => {
    const text = await page({ ...WANT, oldSaid: true });
    for (const said of ['Before you start', '3 new cards now.', '5 with spares.', 'About 30 minutes.', NOT_COPIED, VOUCHES]) expect(text).toContain(said);
    expect(text.match(/PIN of 6 to 8 characters/g)).toHaveLength(1);
    expect(text).toContain('A day-to-day card has a GPG PIN');
  });

  it('counts the day-to-day cards, and says nothing of an old key to a person who has none', async () => {
    const text = await page({ ...WANT, days: 2, old: false, oldSaid: true });
    expect(text).toContain('4 new cards now.');
    expect(text).toContain('6 with spares.');
    expect(text).not.toContain(VOUCHES);
  });

  it('says nothing of the old key while the person did not say whether there is one', async () => {
    const text = await page(WANT);
    expect(text).toContain('Do you have a GPG key already?');
    expect(text).not.toContain(VOUCHES);
    const html = drawn(engine.view(), <Result want={WANT} change={() => undefined} preview={await engine.preview(WANT)} />);
    expect(html).not.toMatch(/<input[^>]*name="old"[^>]*checked/);
    // No link leads on: the button asks for the answer first.
    expect(html).not.toContain('#/make/gpg/plan');
  });

  it('has its own numbers for a certificate root', async () => {
    const text = await page({ way: 'root', place: 'cards', days: 1, old: false, cloudSign: false });
    expect(text).toContain('2 new cards now.');
    expect(text).toContain('4 with spares.');
  });

  it('keeps the answer in the address', () => {
    const address = withWant('#/make/gpg', { ...WANT, oldSaid: true });
    expect(parse(address)).toEqual({ page: 'result', way: 'gpg' });
    expect(wantIn(address)?.oldSaid).toBe(true);
    expect(wantIn(withWant('#/make/gpg', WANT))?.oldSaid).toBeUndefined();
  });
});
