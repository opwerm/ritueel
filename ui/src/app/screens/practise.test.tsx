import { describe, expect, it } from 'vitest';
import type { View } from '../engine/types';
import { drawn, wordsOf } from '../testkit';
import { Keys } from './Keys';
import { OpenPage, PractisePage } from '../areas/changes/pages';

const empty: View = { owners: [], cards: [], left: [] };
const changes = {
  today: { year: 2026, month: 12, day: 30 },
  todayText: '30 Dec 2026',
  keys: [],
  cards: [],
  nextDay: { name: 'day-a', kind: 'card' as const, role: 'day' as const },
  folders: [],
  settings: '',
  backups: [],
  done: [],
};
const said = (view: View, page: Parameters<typeof drawn>[1]) => wordsOf(drawn(view, page));

describe('practise, and keys on another computer', () => {
  it('leads from the first day to both', () => {
    const words = said(empty, <Keys />);
    expect(words).toContain('Use my keys on another computer');
    expect(words).toContain('Practise with test cards');
  });

  it('shows what practising left as practice, and how to take it away', () => {
    const words = said({ ...empty, practice: { folders: ['/home/x/practice'], cards: ['day-a', 'root-a'] } }, <Keys />);
    expect(words).toContain('They are not your keys');
    expect(words).toContain('day-a, root-a');
    expect(words).toContain('ykman openpgp reset');
    expect(words).toContain('ykman piv reset');
    expect(words).toContain('/home/x/practice');
    // a folder that is deleted and still listed stops the emptying of cards
    expect(words).toMatch(/first take the folder off.*ritueel files forget.*Then delete the folder/);
  });

  it('sends a person without cards to Try it', () => {
    const words = said(empty, <PractisePage rest={['gpg']} />);
    expect(words).toContain('No cards?');
    expect(words).toContain('ritueel.id/try/');
  });

  it('says why a folder is not taken, also on a computer with no keys', () => {
    expect(said(empty, <OpenPage />)).toContain('Choose a folder');
    expect(said({ ...empty, changes: { ...changes, refused: 'This folder is on your list already.' } }, <OpenPage />)).toContain('on your list already');
  });
});
