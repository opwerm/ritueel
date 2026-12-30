// The pages outside the app, by name. The address is shown as text; the outfit of the app opens it.
import type { LinkName } from '../engine/types';

const GITHUB = { keys: 'settings/keys', gpg: 'settings/gpg/new', ssh: 'settings/ssh/new' };

/** Every code that a page of the app shows. Each one is a heading of docs/help.md (site.test.tsx holds the two together). */
export const HELP_CODES = ['touch-late', 'card-unplugged', 'fingerprint-differs'] as const;
export type HelpCode = (typeof HELP_CODES)[number];

/**
 * The guides of a goal that the site has a page for. A goal names its guide also when that guide is only a file in the
 * repository; the app then says nothing, because its link would lead to no page. site.test.tsx compares this list with
 * site/published.txt.
 */
export const GUIDES_ONLINE: readonly string[] = ['openpgp-sign-releases'];

/** Is there a page behind this name? */
export const isOnline = (to: LinkName): boolean => to.page !== 'guide' || GUIDES_ONLINE.includes(to.slug);

/** The path on the site, or on GitHub. The address of a help code is short, for a person who types it: the site answers /help with /help/. */
export function pathOf(to: LinkName): string {
  if (to.page === 'github') return GITHUB[to.kind];
  if (to.page === 'help') return `help#${encodeURIComponent(to.code)}`;
  return `guides/${encodeURIComponent(to.slug)}/`;
}

export const addressOf = (to: LinkName): string => `${to.page === 'github' ? 'github.com' : 'ritueel.id'}/${pathOf(to)}`;
