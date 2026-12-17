// What the site needs to know about a published page beyond its text. A page of docs/ is plain
// Markdown: its first line is `# Title`, and it has no front matter. Everything else the site reads
// is here, one entry for each line of site/published.txt, keyed by the path written there.
// site/scripts/sync-content.mjs writes the front matter of each copy from this file, and adds
// `title` (the H1 of the page) and `editUrl` itself.
//
// An entry has `description` (one line of 40 to 160 characters: search results, link previews and
// llms.txt are built from it) and only the settings that page needs:
//   template, hero, tableOfContents, prev, next   Starlight's own front matter keys
//   flow                                           'rows' or 'landing' (site/lib/parts.mjs)
// A page with no entry, an entry for a path that is not published, and any other key fail the build.
// The file is data only.

// What the five case pages share: a page that stands alone, with no side menu, no table of
// contents and no previous or next link.
const landing = { template: 'splash', tableOfContents: false, prev: false, next: false, flow: 'landing' };

export const pages = {
  'index.mdx': {
    description: 'ritueel is a command-line program for root keys, in its design phase. Pick the case that is yours.',
    template: 'splash',
    hero: {
      title: 'Which case is yours?',
      tagline: '<span class="mark" translate="no">ritu<b>eel</b></span>',
    },
  },
  'design.md': {
    description:
      'What ritueel decides, by area, in short sentences, with what is not yet proven and what is only proposed marked; each part links its record.',
    flow: 'rows',
  },

  'pki.md': {
    description:
      'Keep the root of your private CA safe, in a cloud key or on two root cards. ritueel is a command-line program in its design phase.',
    ...landing,
  },
  'sign-releases.md': {
    description:
      'Keep the OpenPGP root of your releases safe, and sign with cosign and OpenPGP together. ritueel is in its design phase.',
    ...landing,
  },
  'commits.md': {
    description:
      'Keep your OpenPGP primary key offline and sign with subkeys on your card. ritueel is a command-line program in its design phase.',
    ...landing,
  },
  'ssh.md': {
    description:
      'Keep the keys behind your SSH logins safe: your own login key, and a break-glass SSH CA key. ritueel is in its design phase.',
    ...landing,
  },
  'logins.md': {
    description:
      'Two YubiKeys guard the few top accounts and 1Password holds the rest. ritueel, a program for root keys, is not needed here.',
    ...landing,
  },

  'learn/index.md': {
    description:
      'How the pages are grouped, where to start from zero, and a table that leads from a goal to its chain, its keys and the pages to read.',
  },
  'learn/what-is-a-root.mdx': {
    description:
      'A root is what outsiders trust without further proof. What it is in X.509 and in OpenPGP, and what is at stake if it is lost or stolen.',
  },
  'learn/custody-chain.md': {
    description:
      'Who or what holds each key from root to leaf, who can use it and under which ceremony, why a break breaks all below it, and how ritueel records it.',
  },
  'learn/chain-private-pki.md': {
    description:
      'The custody chain of a private PKI. Your own root, per-environment intermediates limited by name constraints, workload certificates, and distributing the root.',
  },
  'learn/chain-openpgp.md': {
    description:
      'The custody chain of OpenPGP. A primary key that only certifies, subkeys on a card for signing, encryption and login, and how verifiers learn your fingerprint.',
  },
  'learn/chain-ssh.md': {
    description:
      'The custody chain of SSH, raw keys compared with an SSH certificate authority, user and host certificates, and how a CA key list tells hosts which CAs to trust.',
  },
  'learn/how-a-yubikey-holds-keys.mdx': {
    description:
      'What a YubiKey 5 holds, how PIV, OpenPGP and FIDO2 differ, how a PIV signature happens, and what locks or wipes a card.',
  },
  'learn/how-passkeys-work.mdx': {
    description:
      'What a passkey is, how a sign-in goes, and what the PIN and the touch protect. It is a sub-page of how a YubiKey holds keys.',
  },
  'learn/how-a-kms-key-works.md': {
    description:
      'What an AWS KMS signing key is made of, what limits it, how a signature happens, how a replica works, and how it compares with a card slot.',
  },
  'learn/a-key-in-a-file.mdx': {
    description:
      'What a key file is, what it is good for and what it cannot give, and how a passkey on a root card opens it, with no site and no signature.',
  },
  'learn/choosing-where-a-root-lives.mdx': {
    description:
      'Questions that pick where a root lives (a key file, a pair of root cards or a cloud key), how a key file opens, and what each costs you in a year.',
  },
  'learn/two-roots.md': {
    description:
      'Why one root has more than one key, how public CAs and clients handle two roots or two certificates, how the cards alternate, and how keys move.',
  },
  'learn/life-of-a-root.md': {
    description:
      'A root from birth to recovery in order. Create, sign intermediates or subkeys, record, back up, re-sign, rotate, revoke and recover, and when each step happens.',
  },
  'learn/revoke.md': {
    description:
      'Revoking declares a key untrustworthy now. Why the material is made in advance, how X.509 and OpenPGP differ, and what a revocation reaches and does not reach.',
  },

  'how-it-works/index.mdx': {
    description:
      'ritueel in pictures. Three layers of a key, then the ceremony, signing an intermediate certificate and binding the subkeys of your card. Not built yet.',
  },
  'how-it-works/cards.mdx': {
    description:
      'What a root card, a day-to-day card and a server card hold, drawn slot by slot. Only a part is built; this is the design.',
  },
  'how-it-works/bundle-and-stick.mdx': {
    description:
      'What a bundle holds, and what sits on the USB stick that carries ritueel to the offline system. Not built yet; the directory names on the stick are proposed.',
  },

  'glossary.md': {
    description:
      "The words ritueel's pages and records use in one fixed sense each, with the word a page uses when it differs and the record that decides it.",
  },
  'roadmap.md': {
    description:
      'The milestones of ritueel from M0 to M7 in the order they are built, the gate before the first signed release, and what comes after.',
  },

  'reference/hand-off-contract.md': {
    description:
      'What a system that holds intermediate keys sends ritueel for a certificate, a subkey binding or an SSH CA key listing, and what comes back. Checks and vectors.',
  },
};
