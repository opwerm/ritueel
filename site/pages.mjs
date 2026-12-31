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
    description: 
      'ritueel helps with your GPG key or your own certificate root on YubiKeys. In test, unsigned, reviewed by nobody outside.',
    template: 'splash',
    hero: {
      title: '<span class="mark" translate="no">ritu<b>eel</b></span>',
    },
  },
  'about.md': {
    description: 'What ritueel is, who maintains it, and how it fits with the other projects for a small cloud of your own.',
    tableOfContents: false,
    prev: false,
    next: false,
  },
  'design.md': {
    description:
      'What ritueel decides, by area, in short sentences, with what is not yet proven and what is only proposed marked; each part links its record.',
    flow: 'rows',
  },

  'pki.md': {
    description:
      'Where the root of your private certificate authority should live: in a cloud key or on two root cards. ritueel is in test and was tried with test keys.',
    ...landing,
  },
  'sign-releases.md': {
    description:
      'Keep the OpenPGP root of your releases safe, and sign with cosign and OpenPGP together. ritueel is an early, unsigned pre-release.',
    ...landing,
  },
  'commits.md': {
    description:
      'Sign git commits with a key on your card today, and keep your main GPG key safe. ritueel is an early, unsigned pre-release.',
    ...landing,
  },
  'ssh.md': {
    description:
      'Keep the keys behind your SSH logins safe: your own login key, and a break-glass SSH CA key. ritueel is an early, unsigned pre-release.',
    ...landing,
  },
  'logins.md': {
    description:
      'Two YubiKeys guard the few top accounts and 1Password holds the rest. ritueel, a program for root keys, is not needed here.',
    ...landing,
  },

  'guides/make-a-gpg-key.md': {
    description: 'Make your own GPG key on YubiKeys, with two main keys on two root cards. What is built, and what each version has.',
  },
  'guides/make-a-certificate-root.md': {
    description: 'Make your own certificate root on two root cards, in the app or on the command line, with test keys.',
  },
  'guides/sign-an-intermediate.md': {
    description: 'Sign an intermediate certificate for sluis, OpenBao or cert-manager with your certificate root.',
  },
  'guides/publish-your-key.md': {
    description: 'Put your public GPG key where others look for it, after one yes that names each server.',
  },
  'guides/renew.md': {
    description: 'Renew your GPG key or your certificate root for one more year, with the same keys.',
  },
  'guides/add-a-card.md': {
    description: 'Give one more day-to-day card its own signing and login keys under your main GPG key.',
  },
  'guides/a-lost-card.md': {
    description: 'A card is lost or stolen: end its keys, put a new card in its place and tell the others.',
  },
  'guides/replace-a-key.md': {
    description: 'Make a new key in the place of one that you have, and what of this is not in this version.',
  },
  'guides/end-a-key.md': {
    description: 'Say for good that a key counts no more, and what of this is not in this version.',
  },
  'guides/practise.md': {
    description: 'Do the steps with test keys and spare cards before you make a real key.',
  },
  'guides/openpgp-sign-git.md': {
    description:
      'Sign git commits and tags with an OpenPGP signing subkey on a card, so that GitHub and GitLab show them as verified. It works today, without ritueel.',
  },
  'guides/openpgp-sign-releases.md': {
    description:
      'Sign the files of a release with an OpenPGP signing subkey on a card, with tools that exist today, and tell your users how to check them.',
  },
  'guides/openpgp-ssh-authentication.md': {
    description:
      'Log in to a server over SSH with an OpenPGP authentication subkey on a card, through gpg-agent. It works today, without ritueel.',
  },
  'guides/make-a-recovery-pair.md': {
    description:
      'Make the recovery pair that your backups are closed to, on your own computer: the passphrase on paper, the closed file and its check.',
  },

  'install.md': {
    description:
      'Install ritueel on Linux: download the unsigned pre-release 0.2.0, check it, start it, and see which computer and which cards you need.',
  },
  'reference/commands.md': {
    description: 'The commands that are built in ritueel 0.2.0, one line each, and the exit codes.',
    tableOfContents: false,
  },
  'help.md': {
    description: 'The short codes that the app of ritueel shows when a step cannot go on: what is unchanged, and what to do.',
    tableOfContents: false,
  },
  'guides/index.md': {
    description: "The guides of ritueel in the order of a key's life, with what is built today and what is not built yet.",
    tableOfContents: false,
  },
  'learn/index.md': {
    description: 'Three questions about a root key: what it is, where it lives and what happens to it over its life.',
    tableOfContents: false,
  },

  'learn/what-is-a-root.mdx': {
    description:
      'A root is what outsiders trust without further proof. What it is in X.509 and in OpenPGP, and what is at stake if it is lost or stolen.',
  },
  'learn/life-of-a-root.md': {
    description:
      'A root from birth to recovery in order. Create, sign intermediates or subkeys, record, back up, renew, replace, revoke and recover, and when each step happens.',
  },
  'learn/choosing-where-a-root-lives.mdx': {
    description:
      'Two questions that pick where a root key lives: a key file, a pair of root cards or a cloud key. What each protects against, and what it costs you in a year.',
  },
  'learn/chain-private-pki.md': {
    description:
      'The custody chain of a private PKI. Your own root, per-environment intermediates limited by name constraints, workload certificates, and distributing the root.',
  },
  'learn/chain-openpgp.md': {
    description:
      'The custody chain of OpenPGP. A main GPG key that only certifies, subkeys on a card for signing, encryption and login, and how verifiers learn your fingerprint.',
  },
  'learn/chain-ssh.md': {
    description:
      'The custody chain of SSH, raw keys compared with an SSH certificate authority, user and host certificates, and how a CA key list tells hosts which CAs to trust.',
  },
  'learn/revoke.md': {
    description:
      'Revoking declares a key untrustworthy now. Why the material is made in advance, how X.509 and OpenPGP differ, and what a revocation reaches and does not reach.',
  },

  'how-it-works/index.mdx': {
    description:
      'How ritueel leads you: the result, the plan, the steps. Then in pictures, the ceremony, signing an intermediate and the cards.',
  },

  'glossary.md': {
    description: 'The words of the app, each with the word of the standards beside it, and the words of the decision records.',
  },
  'tested.md': {
    description:
      'Two rehearsals of ritueel on real YubiKeys, with test keys only: what ran, what came out, and what is not proven yet.',
  },

  'roadmap.md': {
    description:
      'The milestones of ritueel in the order of the work: a person\'s keys on cards, the first signed release, then a company\'s root. No dates are promised.',
  },

  'reference/hand-off-contract.md': {
    description:
      'What a system that holds intermediate keys sends ritueel for a certificate, a subkey binding or an SSH CA key listing, and what comes back. Checks and vectors.',
  },
};
