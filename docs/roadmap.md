# Roadmap

Each milestone delivers something a person can use. Dates are not promised; the order is.

**Status:** in test. Versions 0.1.0 and 0.2.0 are released, as unsigned pre-releases. The newest is 0.2.0. More is built than it holds, and comes with the next version, 0.3.0. [Some commands are built](reference/cli.md#built-so-far). No real ceremony has been held. One finding is open: a cut during a write can break a bundle on a real USB stick ([issue #40](https://github.com/opwerm/ritueel/issues/40)). The [status page](/status/) has the numbers.

## In the released version

- A test root, and a person's own OpenPGP key adopted into a key file.
- A person's two main keys on two root cards, and subkeys on a day-to-day card.
- A company's root on two root cards, and the yearly renewal.
- A recovery pair made on its own.

The card ceremonies passed [rehearsals with test keys](tested.md) on one card model and firmware.

## The next version: 0.3.0

It has no date. The formats of its new files are fixed from 0.3.0 on. Each point below is built and comes with the next version.

- An app in a window on your own computer, with one goal per page, beside the command line.
- Your own GPG key and a company's certificate root on YubiKeys, led from the first question to the last step.
- A GPG key for your software.
- A certificate root with its key in AWS KMS. It was tried with a made-up service only, never against AWS.
- Intermediates that a company's root signs and renews. Revoking the certificate of an intermediate is not built.
- Lost cards, ending a key, and the renewal of the new kinds of keys.

The app and its goals in the terminal take test keys on test cards only, **not yet with real root cards**. They refuse real root keys until tests with real test cards have passed. Much of the above was tried with simulated cards only.

## Not in 0.3.0

These come later:

- 1Password and the keyring of your computer, as a place for a key.
- Other clouds than AWS.
- Nitrokey.
- Post-quantum keys.
- Releases signed by ritueel's own root.
- A real root key in a locked file.
- The adoption of a cloud key that already exists.
- Replacing a key that lives in a file.

## The first version

The rows stand in the order of the work. A number is the name of a milestone, not its place.

| Milestone | Delivers | Work |
|---|---|---|
| **Learn (now)** | The teaching. It is done when someone new to PKI has read it end to end and found an answer to each question. | [#27](https://github.com/opwerm/ritueel/issues/27) |
| **M0: Records** | The design is written down once, and the records, the reference pages, the glossary and the teaching say the same. | Done |
| **M1: Proofs on a rehearsal card** | The decided but unproven points are tried on a rehearsal card before anything is built on them. | [#41](https://github.com/opwerm/ritueel/issues/41), [#40](https://github.com/opwerm/ritueel/issues/40) |
| **M3: A person's key** | A person's two OpenPGP primary keys are born, one on each of two root cards, and daily keys on day-to-day cards. The public key goes to the keyservers after a typed confirmation. | [#10](https://github.com/opwerm/ritueel/issues/10), [#44](https://github.com/opwerm/ritueel/issues/44) |
| **M2: Release candidate** | A tagged, unsigned build that a system holding intermediates can pin and test against. It has a software root for tests and the history. | [Issues](https://github.com/opwerm/ritueel/milestone/3) |
| **M6: A company's card roots** | A company's root can live on a pair of root cards, and several bundles can share a pair. Its first part launches with M3: the root is born on the cards beside the person's key. | [#3](https://github.com/opwerm/ritueel/issues/3), [#36](https://github.com/opwerm/ritueel/issues/36) |
| **M5: First signed release** | A checksum file signed by a release subkey that the project's root binds, with a keyless signature beside it. | [#42](https://github.com/opwerm/ritueel/issues/42), [#13](https://github.com/opwerm/ritueel/issues/13), [#7](https://github.com/opwerm/ritueel/issues/7) |
| **M4: A company's cloud root** | The key store for AWS KMS is built. A company's root is made there, and a drill shows that it can be recovered. A root key can be replaced without breaking anyone. | [Issues](https://github.com/opwerm/ritueel/milestone/5) |
| **M7: Afterwards** | What is designed and waits for a user: more drills, and software keys in 1Password or the system keyring. | [Issues](https://github.com/opwerm/ritueel/milestone/8) |

### Where each milestone stands

| Milestone | Built | Still open |
|---|---|---|
| M0 | The written design. | |
| M1 | The proofs are being written up. | Issues #41 and #40. |
| M3 | The keys on cards. Sending the public key to the keyservers comes with the next version. | A real ceremony. No real keyserver was asked yet. |
| M2 | Tagged, unsigned builds, the software root for tests and the history. The app takes the place of the read-only page ([record 0018](decisions/0018-ritueel-is-used-wholly-in-its-app-or-on-the-command-line.md)). | |
| M6 | The root born on two cards. Intermediates, a lost root card, and adding and ending root keys come with the next version. | Real root cards in the app. |
| M5 | Signing a file with a key in AWS KMS comes with the next version. It was never run against AWS. | The first signed release of ritueel. |
| M4 | A root made in AWS KMS, its renewal and its intermediates come with the next version. They were never run against AWS. | Adopting a key that exists, replacing a cloud root key, and the drill. |
| M7 | The guided goals in the app and the terminal come with the next version. | Drills, 1Password and the system keyring. |

### Why this order

- One person's key is the smallest case, so M3 comes first. An existing key can be adopted; it then vouches for the new one ([record 0008](decisions/0008-a-persons-own-key.md)).
- A person's key and a company's root on cards launch together, after all of their development: one launch.
- At the launch the company's root is born on the two root cards, in one ceremony, and certifies nothing yet. A root that the company has in a cloud stays trusted by its clients ([record 0004](decisions/0004-the-cloud-root.md), rule 16). The launch needs no cloud key store.
- Certifying intermediates with the card roots comes with the next version. The break-glass SSH CA key comes later.
- M5 follows the launch ([record 0009](decisions/0009-release-keys-and-the-keyring.md), rules 14 and 29). It needs the root born on cards and its revocation signatures stored apart. It also needs passed rehearsals on test cards and two verifier checks. A recovery drill on the real root keys gets a date; M5 does not wait for it.
- The way to replace a company's lost root card comes with the next version. In 0.2.0 the other card still works, but there is no spare.
- The cloud root is not in M2, because the launch does not need it.

## After the first version

Nothing here is planned in detail. Each point starts as a decision proposal.

- A post-quantum root ([#15](https://github.com/opwerm/ritueel/issues/15)).
- More key stores: Google Cloud KMS and Azure Key Vault ([#21](https://github.com/opwerm/ritueel/issues/21)), and Nitrokey ([#20](https://github.com/opwerm/ritueel/issues/20)).
- A person's primary key in a cloud key of a personal account ([#49](https://github.com/opwerm/ritueel/issues/49)).
- Recipes for Vault, OpenBao, step-ca and AWS Private CA under a ritueel root.
- A Go library that creates the cloud keys and their policies.

## How to follow

Each work item is an [issue](https://github.com/opwerm/ritueel/issues) with a "done when". A change to this plan is a pull request to this page.
