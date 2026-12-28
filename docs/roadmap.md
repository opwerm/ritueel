# Roadmap

Each milestone delivers something a person can use. Dates are not promised; the order is.

**Status as of 2026-12-28:** in test. The newest version is 0.2.0, an unsigned pre-release. The written design (M0) is done. The proofs on a rehearsal card (M1) are being written up. [Some commands are built](reference/cli.md#built-so-far). A person's main keys and a company's root on two cards are built and passed [rehearsals with test keys](tested.md) on one card model and firmware; no real ceremony has been held. The yearly renewal of a person's published key and of a company's root is built and passed the same kind of rehearsal. So did a recovery pair made on its own and a company's birth that takes it over. One finding is open: a cut during a write can break a bundle on a real USB stick ([issue #40](https://github.com/opwerm/ritueel/issues/40)). The [status page](/status/) has the numbers.

## The first version

The rows stand in the order of the work. A number is the name of a milestone, not its place.

| Milestone | Delivers | Work |
|---|---|---|
| **Learn (now)** | The teaching. It is done when someone new to PKI has read it end to end and found an answer to each question. | [#27](https://github.com/opwerm/ritueel/issues/27) |
| **M0: Records** | The design is written down once, and the records, the reference pages, the glossary and the teaching say the same. | Done |
| **M1: Proofs on a rehearsal card** | The decided but unproven points are tried on a rehearsal card before anything is built on them. | [#41](https://github.com/opwerm/ritueel/issues/41), [#40](https://github.com/opwerm/ritueel/issues/40) |
| **M3: A person's key** | A person's two OpenPGP primary keys are born, one on each of two root cards, and daily keys on day-to-day cards. The public key goes to the keyservers after a typed confirmation. | [#10](https://github.com/opwerm/ritueel/issues/10), [#44](https://github.com/opwerm/ritueel/issues/44) |
| **M2: Release candidate** | A tagged, unsigned build that a system holding intermediates can pin and test against. It has a software root for tests, the history and a read-only page. | [Issues](https://github.com/opwerm/ritueel/milestone/3) |
| **M6: A company's card roots** | A company's root can live on a pair of root cards, and several bundles can share a pair. Its first part launches with M3: the root is born on the cards beside the person's key. | [#3](https://github.com/opwerm/ritueel/issues/3), [#36](https://github.com/opwerm/ritueel/issues/36) |
| **M5: First signed release** | A checksum file signed by a release subkey that the project's root binds, with a keyless signature beside it. | [#42](https://github.com/opwerm/ritueel/issues/42), [#13](https://github.com/opwerm/ritueel/issues/13), [#7](https://github.com/opwerm/ritueel/issues/7) |
| **M4: A company's cloud root** | The key store for AWS KMS is built. A company's root there is adopted, and a drill shows that it can be recovered. A root key can be replaced without breaking anyone. | [Issues](https://github.com/opwerm/ritueel/milestone/5) |
| **M7: Afterwards** | What is designed and waits for a user: the guided mode, more drills, and software keys in 1Password or the system keyring. | [Issues](https://github.com/opwerm/ritueel/milestone/8) |

### Why this order

- One person's key is the smallest case, so M3 comes first. An existing key can be adopted; it then vouches for the new one ([record 0008](decisions/0008-a-persons-own-key.md)).
- A person's key and a company's root on cards launch together, after all of their development: one launch.
- At the launch the company's root is born on the two root cards, in one ceremony, and certifies nothing yet. A root that the company has in a cloud stays trusted by its clients ([record 0004](decisions/0004-the-cloud-root.md), rule 16). The launch needs no cloud key store.
- Certifying intermediates with the card roots, and the break-glass SSH CA key, come later.
- M5 follows the launch ([record 0009](decisions/0009-release-keys-and-the-keyring.md), rules 14 and 29). It needs the root born on cards and its revocation signatures stored apart. It also needs passed rehearsals on test cards and two verifier checks. A recovery drill on the real root keys gets a date; M5 does not wait for it.
- The way to replace a company's lost root card is built after the launch and before M5. Until then the other card still works, but there is no spare.
- M4 and the rest of M6 follow. The cloud root is not in M2, because the launch does not need it.

## After the first version

Nothing here is planned in detail. Each point starts as a decision proposal.

- A post-quantum root ([#15](https://github.com/opwerm/ritueel/issues/15)).
- More key stores: Google Cloud KMS and Azure Key Vault ([#21](https://github.com/opwerm/ritueel/issues/21)), and Nitrokey ([#20](https://github.com/opwerm/ritueel/issues/20)).
- A person's primary key in a cloud key of a personal account ([#49](https://github.com/opwerm/ritueel/issues/49)).
- Recipes for Vault, OpenBao, step-ca and AWS Private CA under a ritueel root.
- A Go library that creates the cloud keys and their policies.

## How to follow

Each work item is an [issue](https://github.com/opwerm/ritueel/issues) with a "done when". A change to this plan is a pull request to this page.
