import { describe, expect, it } from 'vitest';
import type { ChangesLeft } from '../../engine/changes';
import type { View } from '../../engine/types';
import * as form from '../../program/form';
import { drawn, wordsOf } from '../../testkit';

// An end of a key that stopped half way stands on the first page, and leads to the one page that finishes it.

const group = { way: 'root' as const, name: 'Example root', state: 'Made.', about: 'Two cards.', tiles: [] };
const viewOf = (left: ChangesLeft): View => ({ owners: [{ id: 'me', name: 'Quokka Tester', groups: [group] }], cards: [], left: [left] });
type Stopped = Omit<Extract<ChangesLeft, { kind: 'end-stopped' }>, 'kind'>;

const CASES: [string, Stopped, string, string | undefined][] = [
  ['a card that is lost', { why: 'lost', key: 'card-1', card: 'root-a' }, 'The end of the key on root-a stopped half way.', '#/card/card-1/lost'],
  ['a key from before', { why: 'end', key: 'me/brought' }, 'The end of your old GPG key stopped half way.', '#/key/me/brought/end'],
  ['a stolen key from before', { why: 'stolen', key: 'me/brought' }, 'The end of your old GPG key stopped half way.', '#/key/me/brought/stolen'],
  ['an end of the command line', { why: 'elsewhere', card: 'root-a' }, 'the command ritueel revoke does', undefined],
];

describe('an end that stopped half way', () => {
  it.each(CASES)('%s', (_, stopped, says, leads) => {
    const view = viewOf({ kind: 'end-stopped', ...stopped });
    expect(form.view(view)).toBeUndefined();
    const html = drawn(view);
    expect(wordsOf(html)).toContain(says);
    expect(wordsOf(html)).not.toContain('Your keys are in order.');
    expect(html.includes('Finish it')).toBe(leads !== undefined);
    if (leads) expect(html).toContain(`href="${leads}"`);
  });

  it('a page that nobody knows is refused', () => {
    expect(form.view({ owners: [], cards: [], left: [{ kind: 'end-stopped', why: 'again' }] })).toBeDefined();
  });
});
