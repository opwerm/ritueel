import { describe, expect, it } from 'vitest';
import type { ChangesLeft } from '../../engine/changes';
import type { View } from '../../engine/types';
import * as form from '../../program/form';
import { drawn, wordsOf } from '../../testkit';

// An end of a key that stopped half way stands on the first page, and leads to the page that finishes it. When nobody knows why the key
// ends, it leads to both pages, and says what each of them means.

const group = { way: 'root' as const, name: 'Example root', state: 'Made.', about: 'Two cards.', tiles: [] };
const viewOf = (left: ChangesLeft): View => ({ owners: [{ id: 'me', name: 'Quokka Tester', groups: [group] }], cards: [], left: [left] });
type Stopped = Omit<Extract<ChangesLeft, { kind: 'end-stopped' }>, 'kind'>;

const CASES: [string, Stopped, string, string | undefined][] = [
  ['a card that is lost', { why: 'lost', on: 'card-1', card: 'root-a' }, 'The end of the key on root-a stopped half way.', '#/card/card-1/lost'],
  ['a root key that was replaced', { why: 'end', key: 'me/root-main', on: 'card-1', card: 'root-a' }, 'The end of the key on root-a stopped half way.', '#/key/me/root-main/end/card-1'],
  ['a stolen root key beside a main key', { why: 'stolen', key: 'me/root-main', on: 'card-1', card: 'root-a' }, 'The end of the key on root-a stopped half way.', '#/key/me/root-main/stolen/card-1'],
  ['a key from before', { why: 'end', key: 'me/brought' }, 'The end of your old GPG key stopped half way.', '#/key/me/brought/end'],
  ['a stolen key from before', { why: 'stolen', key: 'me/brought' }, 'The end of your old GPG key stopped half way.', '#/key/me/brought/stolen'],
  ['an end of the command line', { why: 'elsewhere', card: 'root-a', on: 'card-1' }, 'the command ritueel revoke does', undefined],
];

describe('an end that stopped half way', () => {
  it.each(CASES)('%s', (_, stopped, says, leads) => {
    const view = viewOf({ kind: 'end-stopped', ...stopped });
    expect(form.view(view)).toBeUndefined();
    const html = drawn(view);
    expect(wordsOf(html)).toContain(says);
    expect(wordsOf(html)).not.toContain('Your keys are in order.');
    expect(wordsOf(html)).not.toContain('do not say why');
    expect(html.includes('Finish it')).toBe(leads !== undefined);
    if (leads) expect(html).toContain(`href="${leads}"`);
  });

  it.each([
    ['lost', '#/card/card-1/lost'],
    ['stolen', '#/key/me/root-main/stolen/card-1'],
  ] as const)('nobody knows why, and the first page is %s', (why, leads) => {
    const view = viewOf({ kind: 'end-stopped', why, key: 'me/root-main', on: 'card-1', card: 'root-a', either: true });
    expect(form.view(view)).toBeUndefined();
    const html = drawn(view);
    for (const says of ['do not say why the key ends', 'for ever', 'Lost or stolen: somebody else may have the key.', 'Only replaced: another key took its place', 'It is lost or stolen', 'It was only replaced'])
      expect(wordsOf(html)).toContain(says);
    expect(html).not.toContain('Finish it');
    expect(html).toContain(`href="${leads}"`);
    expect(html).toContain('href="#/key/me/root-main/end/card-1"');
  });

  it('a page that nobody knows is refused', () => {
    expect(form.view({ owners: [], cards: [], left: [{ kind: 'end-stopped', why: 'again' }] })).toBeDefined();
  });
});
