// Words that several pages share.
import type { Use } from '../engine/sign';
import type { PinWanted, Way } from '../engine/types';

/** "root-a", "root-a and root-b", "root-a, root-b and day-a". */
export const list = (names: readonly string[]): string => (names.length < 2 ? (names[0] ?? '') : `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`);

/** "the PIN of root-a", "the GPG PIN of day-a". */
export const pinName = (pin: PinWanted) => `the ${pin.which === 'gpg' ? 'GPG PIN' : 'PIN'} of ${pin.card}`;

/** Said where the passphrase is chosen and where the root cards are put away. */
export const PASSPHRASE_APART = 'Keep the passphrase and the root cards in different places: both together can set a new PIN.';

/** Said on the step after "Use it on this computer" when the person said "Done" and saved no file. */
export const useNotSaved = (card: string) => `The commands for this computer were not saved as a file: you find them again under Cards, ${card}, “Use it on this computer”.`;

/** For whom an intermediate makes certificates. */
export const USE_WORDS: Record<Use, string> = { servers: 'servers', clients: 'clients', both: 'servers and clients' };

/** The three things that ritueel makes, in the agreed order. */
export const WAYS: readonly Way[] = ['gpg', 'root', 'software'];

export const WAY_WORDS: Record<Way, { whole: string; key: string; keys: string; title: string; choice: string; what: string; make: string }> = {
  gpg: {
    whole: 'GPG key',
    key: 'main key',
    keys: 'main keys',
    title: 'Your GPG key',
    choice: 'My GPG key',
    what: 'To sign my work, log in and open my mail.',
    make: 'Make my GPG key',
  },
  root: {
    whole: 'certificate root',
    key: 'root key',
    keys: 'root keys',
    title: 'Your certificate root',
    choice: 'My own certificate root',
    what: 'To give certificates to my servers and services.',
    make: 'Make my own certificate root',
  },
  software: {
    whole: 'software key',
    key: 'main key',
    keys: 'main keys',
    title: 'Your software key',
    choice: 'A GPG key for my software',
    what: 'So that others can check what I release.',
    make: 'A GPG key for my software',
  },
};
