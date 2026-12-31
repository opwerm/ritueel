// The five entries on top of every page, the side list that belongs to each of them, and the two
// facts of the footer. Plain data, no dependency: astro.config.mjs, the route middleware, the
// components and the link rule all read it.

import { RELEASE } from './release.mjs';

// Where "Try it" leads: the app with made-up cards, built from ui/ by `just ui-try-site`. The address of
// the old demo, /demo/, is forwarded to it (site/public/_redirects).
export const TRY_IT = '/try/';

/** The newest release, as the footer says it. */
export const VERSION = RELEASE.version;

// The five entries, in this order, on every page.
export const MENU = [
  { id: 'guides', label: 'Guides', href: '/guides/' },
  { id: 'understand', label: 'Understand', href: '/learn/' },
  { id: 'try', label: 'Try it', href: TRY_IT },
  { id: 'status', label: 'Status', href: '/status/' },
  { id: 'about', label: 'About', href: '/about/' },
];

const slug = (s, label) => ({ slug: s, ...(label ? { label } : {}) });

// The side list of each section, as groups of Starlight's sidebar. The label of a group is unique:
// the route middleware picks the groups of the section of a page by their labels.
export const SECTIONS = {
  guides: [
    { label: 'Start', items: [slug('guides', 'All guides'), slug('install', 'Install ritueel'), { label: 'Try it in your browser', link: TRY_IT }] },
    // The groups stand in the order of the overview (docs/guides/index.md).
    {
      label: 'Make',
      items: [
        slug('guides/make-a-gpg-key', 'Make your GPG key'),
        slug('guides/make-a-certificate-root', 'Make a certificate root'),
        slug('guides/sign-an-intermediate', 'Sign an intermediate'),
        slug('guides/practise', 'Practise first'),
      ],
    },
    {
      label: 'Afterwards',
      items: [slug('guides/publish-your-key', 'Publish your public key'), slug('guides/make-a-recovery-pair', 'A recovery pair for backups')],
    },
    { label: 'Every year', items: [slug('guides/renew', 'Renew for a year')] },
    {
      label: 'When something changes',
      items: [
        slug('guides/add-a-card', 'Add a day-to-day card'),
        slug('guides/a-lost-card', 'A lost or stolen card'),
        slug('guides/replace-a-key', 'Replace a key'),
        slug('guides/end-a-key', 'End a key'),
      ],
    },
    {
      label: 'Use your keys',
      items: [
        slug('guides/openpgp-sign-git', 'Sign git commits'),
        slug('guides/openpgp-ssh-authentication', 'SSH with a key on a card'),
        slug('guides/openpgp-sign-releases', 'Sign releases'),
      ],
    },
    { label: 'Reference', items: [slug('help', 'Help codes'), slug('reference/commands', 'Commands')] },
  ],
  understand: [
    { label: 'Overview', items: [slug('learn', 'All questions'), slug('how-it-works', 'How it works'), slug('glossary', 'Words')] },
    {
      label: 'What is it?',
      items: [
        slug('learn/what-is-a-root', 'What is a root?'),
        slug('learn/chain-openpgp', 'OpenPGP'),
        slug('learn/chain-private-pki', 'Private PKI'),
        slug('learn/chain-ssh', 'SSH'),
      ],
    },
    { label: 'Where does it live?', items: [slug('learn/choosing-where-a-root-lives', 'Where a root key lives')] },
    { label: 'What happens to it?', items: [slug('learn/life-of-a-root', 'The life of a root'), slug('learn/revoke', 'Revoke')] },
  ],
  status: [
    { label: 'Status', items: [{ label: 'What is built', link: '/status/' }, slug('tested', 'Tested on real cards'), slug('roadmap', 'Roadmap')] },
  ],
  about: [{ label: 'About', items: [slug('about', 'About ritueel'), slug('design', 'The design')] }],
};

/** The section of a page address, or undefined (the start page, a case page, not found). */
export function sectionOf(path) {
  if (/^\/(guides|install|help)\//.test(path) || path.startsWith('/reference/commands/')) return 'guides';
  if (/^\/(learn|how-it-works|glossary)\//.test(path)) return 'understand';
  if (/^\/(status|tested|roadmap)\//.test(path)) return 'status';
  if (/^\/(about|design)\//.test(path) || path.startsWith('/reference/hand-off-contract/')) return 'about';
  return undefined;
}
