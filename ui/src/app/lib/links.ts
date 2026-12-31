// The pages outside the app, by name. The address is shown as text; the outfit of the app opens it.
import type { LinkName } from '../engine/types';

const GITHUB = { keys: 'settings/keys', gpg: 'settings/gpg/new', ssh: 'settings/ssh/new' };

/**
 * Every help code of ritueel (internal/stophelp). Each one is a heading of docs/help.md.
 * A page of the app can name only one of these.
 */
export const HELP_CODES = [
  'touch-late',
  'card-unplugged',
  'fingerprint-differs',
  'card-refused',
  'pin-wrong',
  'pin-few-tries',
  'pin-locked',
  'pin-factory',
  'card-missing',
  'card-busy',
  'card-not-usable',
  'card-not-empty',
  'card-not-for-this',
  'card-file',
  'passphrase-wrong',
  'passphrase-not-accepted',
  'old-backup',
  'key-folder',
  'output-folder',
  'recovery-pair',
  'revocation-file',
  'other-root-card',
  'revoke-finds-nothing',
  'export-file',
  'old-key-needs-change',
  'written-file',
  'key-ended',
  'half-made-key',
  'plan-out-of-date',
  'other-version',
  'clock-wrong',
  'bundle-busy',
  'plan-open',
  'plan-stopped',
  'bundle-damaged',
  'not-your-bundle',
  'check-incomplete',
  'cloud-session',
  'cloud-address',
  'cloud-policy',
  'cloud-key',
  'nothing-to-do',
  'not-built',
  'limit-reached',
  'file-refused',
  'not-published',
] as const;
export type HelpCode = (typeof HELP_CODES)[number];

/**
 * The guides of a goal that the site has a page for. A goal names its guide also when that guide is only a file in the
 * repository; the app then says nothing, because its link would lead to no page.
 */
export const GUIDES_ONLINE: readonly string[] = [
  'a-lost-card',
  'add-a-card',
  'end-a-key',
  'make-a-certificate-root',
  'make-a-gpg-key',
  'openpgp-sign-releases',
  'practise',
  'publish-your-key',
  'renew',
  'replace-a-key',
  'sign-an-intermediate',
];

/** Is there a page behind this name? */
export const isOnline = (to: LinkName): boolean => to.page !== 'guide' || GUIDES_ONLINE.includes(to.slug);

/** The path on the site, or on GitHub. The address of a help code is short, for a person who types it: the site answers /help with /help/. */
export function pathOf(to: LinkName): string {
  if (to.page === 'github') return GITHUB[to.kind];
  if (to.page === 'help') return `help#${encodeURIComponent(to.code)}`;
  return `guides/${encodeURIComponent(to.slug)}/`;
}

export const addressOf = (to: LinkName): string => `${to.page === 'github' ? 'github.com' : 'ritueel.id'}/${pathOf(to)}`;
