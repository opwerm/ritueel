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
  'pin-not-sent',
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
  'key-not-to-end',
  'key-not-to-add',
  'export-file',
  'old-key-needs-change',
  'written-file',
  'key-ended',
  'half-made-key',
  'root-key-returns',
  'root-key-stays',
  'plan-out-of-date',
  'other-version',
  'clock-wrong',
  'bundle-busy',
  'plan-open',
  'plan-stopped',
  'request-missing',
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
  'card-holds-key-in-use',
  'card-key-gone',
  'card-in-plan',
  'card-folder-missing',
  'card-not-readable',
  'card-records-not-read',
  'card-part-off',
  'reset-blocked',
  'card-not-reset',
  'card-opens-old-mail',
  'card-without-name',
  'card-never-empty',
  'card-changed',
  'reset-unfinished',
  'maker-key-changed',
] as const;
export type HelpCode = (typeof HELP_CODES)[number];

/**
 * The guides of a goal that the site has a page for. A goal names its guide also when that guide is only a file in the
 * repository; the app then says nothing, because its link would lead to no page.
 */
export const GUIDES_ONLINE: readonly string[] = ['openpgp-sign-git', 'openpgp-sign-releases', 'openpgp-ssh-authentication'];

/** The titles of the guides of a plan that are only files of ritueel today, in docs/guides. A test holds them to the files. */
export const GUIDE_FILES: Record<string, string> = {
  'after-a-ceremony': 'After a ceremony',
  'company-root-on-two-cards': 'A company’s root on two cards',
  'lost-root-card': 'A lost root card',
  'main-keys-on-cards': 'Main keys on root cards',
  'personal-openpgp': 'Your own OpenPGP key',
  'prepare-a-root-card': 'Prepare a root card',
  're-sign-yearly': 'Re-sign every year',
  'revoke-a-key': 'Revoke a key',
  'rotate-a-key': 'Rotate a key',
};

/** Is there a page behind this name? */
export const isOnline = (to: LinkName): boolean => to.page !== 'guide' || GUIDES_ONLINE.includes(to.slug);

/** The maker's shop with the covers of cards (internal/weblink holds the same pages). ritueel is not connected with it. */
const SHOP = { full: 'product/yubistyle-covers-usb-a-c-nfc/', '5c': 'product/yubistyle-covers-usb-c/' };

/** The path on the site, on GitHub or in the shop. The address of a help code is short, for a person who types it: the site answers /help with /help/. */
export function pathOf(to: LinkName): string {
  if (to.page === 'github') return GITHUB[to.kind];
  if (to.page === 'shop') return SHOP[to.kind];
  if (to.page === 'help') return `help#${encodeURIComponent(to.code)}`;
  if (to.page === 'try') return 'try/';
  if (to.page === 'another-card') return 'tested#another-card';
  return `${to.page === 'learn' ? 'learn' : 'guides'}/${encodeURIComponent(to.slug)}/`;
}

export const addressOf = (to: LinkName): string => `${to.page === 'github' ? 'github.com' : to.page === 'shop' ? 'www.yubico.com' : 'ritueel.id'}/${pathOf(to)}`;
