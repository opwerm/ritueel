# ritueel

ritueel helps one person or a small team keep a private root and an OpenPGP primary key for years without losing it, leaking it, misusing it or letting it expire. It teaches the model first, and its tools run each ceremony with the person deciding.

> **The name.** *ritueel* is Dutch for "ritual" (plural *rituelen*). Pronounced /ri.tyˈʋeːl/ (ri‧tu‧eel), roughly "ree-tü-VAYL", stress on the last syllable. [Hear it](https://commons.wikimedia.org/wiki/File:Nl-ritueel.ogg) · [Wiktionary](https://en.wiktionary.org/wiki/ritueel)

The site at [ritueel.id](https://ritueel.id) leads you from your case to what you can do, some of it today, and explains the root key behind it: what it is, where it can live and how its life goes. The tools come after, because the steps are mostly manual ceremonies. ritueel is open source (MIT). The program is written in Go; its local page is written in TypeScript (`ui/`).

An issue or pull request number in an older text refers to [truvity/ritueel](https://github.com/truvity/ritueel).

A release archive holds this file without the folders it links to. Read the links in [the repository](https://github.com/opwerm/ritueel), at the tag of your version.

The site is slim on purpose. The long explanations are read here on GitHub, under `docs/`: the [custody chain](docs/learn/custody-chain.md), [how a YubiKey holds keys](docs/learn/how-a-yubikey-holds-keys.md), [how passkeys work](docs/learn/how-passkeys-work.md), [how a KMS key works](docs/learn/how-a-kms-key-works.md) and the [key stores compared](docs/learn/compared.md). So are most guides, the tool pages, the specifications and the research.

> **Status: in test. The newest version is 0.2.0, an unsigned pre-release that nobody outside has reviewed. Part of the program is built: [the list of commands](docs/reference/cli.md#built-so-far) says what each one does today. It works for test roots and for a person's own OpenPGP key in a key file, it can make that key's signing and SSH subkeys on a YubiKey, and it can keep a person's two main keys and a company's root on root cards. The card ceremonies are proven with test keys on one card model and firmware ([the first](docs/research/rehearsals-on-real-cards-2026-12-27.md) and [the second](docs/research/rehearsal-of-the-renewals-on-real-cards-2026-12-28.md) rehearsals); no real ceremony has been held, and the program is early. It can renew a person's published key on a root card and a company's root each year. Built, and coming with the next version, 0.3.0: an app in a window, intermediates, a certificate root in AWS KMS (never run against AWS), a GPG key for software, renewing and ending an adopted key, and replacing a company's lost root card. The app takes test keys on test cards only, not yet with real root cards.** The decision records are accepted. M0, the written design, is done, and the proofs of M1 are being written up, as the [roadmap](docs/roadmap.md) says.

## What ritueel does

| Area | What it covers |
|---|---|
| Roots | Create, vouch for, overlap, supersede, revoke and expire X.509 CA roots and OpenPGP primary keys, across key stores. |
| Intermediate ceremonies | Verify where an intermediate key lives, sign its certificate request, and bind its OpenPGP subkey. |
| Trust files | CA bundles, signed root lists, SSH CA key lists and the public keyring file, which your own pipeline packages and publishes. |
| Records | A hash-chained record of every ceremony. |
| After a ceremony | A printed list of what to do next, and an optional upload of your public OpenPGP key to two known keyservers or to your own list (comes with the next version). |
| Personal OpenPGP | A primary key (an existing one may be adopted), daily subkeys on a card, and keyring upkeep. |
| Teaching | The site, the longer Learn pages, and one guide per ritual and transition with drills on test keys (most guides are read here on GitHub). |
| App and guided goals | An app in a window on your own computer, and the same goals in the terminal, one question at a time (comes with the next version). Nothing happens without your yes. |

ritueel does not sign online, issue leaf certificates or store secrets, and it changes only your bundle. That is the work of a system that holds intermediates. [sluis](https://sluis.id) is designed to be one; it issues no certificates yet. The two exchange standard formats through a versioned contract and depend on neither each other nor shared product code.

## Read

- [Learn](docs/learn/index.md), all the teaching pages, starting with [what a root is](docs/learn/what-is-a-root.mdx), then the [principles](docs/principles.md).
- [Decision records](docs/decisions/README.md), each with the roads not taken; the first eighteen are in the history of the repository.
- [Hand-off contract](docs/reference/hand-off-contract.md): what a system that holds intermediates sends and gets back, with [test vectors](testdata/hand-off/).
- [Roadmap](docs/roadmap.md).

## Take part

Read [CONTRIBUTING.md](CONTRIBUTING.md). Who decides what is in [GOVERNANCE.md](GOVERNANCE.md). People and AI agents follow the same rules, written in [docs/contributing](docs/contributing.md) and short-formed in [AGENTS.md](AGENTS.md). Security reports go through [SECURITY.md](SECURITY.md), never through an issue.

## Licence

[MIT](LICENSE).
