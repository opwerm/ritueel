// Words that several pages of this area share.
import type { KeyFacts } from '../../engine/changes';
import type { Place, Way } from '../../engine/types';
import { list, WAY_WORDS } from '../../lib/words';

/** Above the heading of a sheet. With several owners it says whose key it is. */
export const kickerOf = (way: Way, owner?: string) => (owner ? `${owner}: ${WAY_WORDS[way].whole}` : WAY_WORDS[way].title);

export const home = (place: Place, names: string[]) =>
  place === 'cards' ? `on the root cards ${list(names)}` : place === 'cloud' ? 'in a cloud key service' : 'in a locked file on this computer';

/** The words for an old key. A certificate root on two cards had two root keys, both valid. */
export interface OldWords {
  word: string;
  it: 'it' | 'them';
  /** What is valid until the day. */
  until: string;
}
export function oldWords(way: Way, names: number, brought: boolean): OldWords {
  if (brought) return { word: 'GPG key', it: 'it', until: 'it stays valid' };
  if (way !== 'root') return { word: 'main key', it: 'it', until: 'both keys are valid' };
  return { word: names > 1 ? 'root keys' : 'root key', it: names > 1 ? 'them' : 'it', until: 'the old and the new root keys are valid' };
}
export const oldOf = (key: KeyFacts) => oldWords(key.way, key.names.length, key.kind === 'brought');
