// The pages outside the app, by name. The address is shown as text; the outfit of the app opens it.
import type { LinkName } from '../engine/types';

const GITHUB = { keys: 'settings/keys', gpg: 'settings/gpg/new', ssh: 'settings/ssh/new' };

/** The path on the site, or on GitHub. A guide has two switches: the place of the key, and the way (the app or the command line). */
export function pathOf(to: LinkName): string {
  if (to.page === 'github') return GITHUB[to.kind];
  if (to.page === 'help') return `help#${encodeURIComponent(to.code)}`;
  return `guides/${encodeURIComponent(to.slug)}/?${to.place ? `place=${to.place}&` : ''}way=app`;
}

export const addressOf = (to: LinkName): string => `${to.page === 'github' ? 'github.com' : 'ritueel.id'}/${pathOf(to)}`;
