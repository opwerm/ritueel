# 0019 — A GPG key and a certificate root are two ways, and a main key lives in one place that can change

**Status:** Accepted
**Date:** 2026-12-30

## Decision

1. ritueel asks first what the person wants to make: their own GPG key, a GPG key for their software, or their own certificate root (PKI). The first two are one way with other keys below. Each way shows only its own questions, words and steps.
2. An owner may have several GPG keys and several certificate roots. Each one that is made as a goal of its own gets a bundle of its own. So a person's own certificate root is one owner in the app and a second bundle below, and rule 2 of [record 0006](0006-bundle-history-and-trust-files.md) holds. This amends rule 5 of [record 0001](0001-what-ritueel-is.md) and rule 31 of [record 0003](0003-root-cards.md): both kinds in one bundle stay possible, and are not required.
3. A certificate root needs no personal GPG key, and its bundle can prepare its own root cards. When another bundle of the holder already keeps a pair of root cards, ritueel offers that pair, within the limits of rules 7 and 8 of record 0003.
4. A GPG key for software needs no certificate root. On two cards, one main key is published and the other is its standby, as for a person ([record 0008](0008-a-persons-own-key.md), rules 21, 31, 32, 34 and 39). The keyring file holds both, so whoever has it knows the standby before it is needed. The published key binds the signing keys. This amends rule 7 of [record 0009](0009-release-keys-and-the-keyring.md) and rule 16 of [record 0007](0007-changing-and-losing-a-root.md).
5. A main key lives in one place: two root cards, a cloud key service, or a locked file. No root is set up to stay in two kinds of place. This holds for all three things of rule 1. It replaces the last sentence of rule 2 of [record 0004](0004-the-cloud-root.md) and amends rule 8 of record 0008.
6. The place of the main key does not limit the places of the keys below it. A signing key lives in a cloud key service, on a card or in a locked file, also below a person's own GPG key. Login and mail keys live only on a card. This amends rule 9 of record 0008.
7. A signing key for releases in the cloud is a lasting choice. It may sign without a person present; the main key never does. This amends rules 10 and 11 of record 0009.
8. When the main key and a key below it are both in the cloud, one account is enough, with a key policy and a role of its own for each. ritueel recommends two accounts and says why: an administrator of the one account can change both. This amends rule 1 of record 0004.
9. A main key or a root key may live in a locked file, also for a company. ritueel may open it on the person's normal computer, in a ceremony only, and keeps it out of swap ([record 0017](0017-a-command-that-opens-a-secret-protects-its-memory.md)). It says once that a file can be copied without a trace, also by a bad program on that computer, and the person accepts that. The file has backups in two places and is replaced within three years ([record 0002](0002-where-a-key-lives.md), rule 15). This replaces rule 8 of record 0002, and amends rules 7 and 11 of record 0002 and rule 22 of [record 0005](0005-a-ceremony-and-where-it-runs.md).
10. A person may replace a key at any time, in the same kind of place or in another: new cards, another cloud account, a new file. The wish of the person is an event. ritueel proposes no date of its own beyond the limits of record 0002. This amends rule 16 of record 0002 and rule 9 of record 0009.
11. Every replacement of a main key or a root key is one procedure: a new key is made in the new place, the old key vouches for it, both are valid for a time, and then the old key is ended. No key is copied (record 0007, rule 10). Only during this time may a root have keys in two kinds of place or on two pairs of cards.
12. A replacement on cards uses a new pair. The old cards keep their keys and are never erased. The free row of rule 7 of record 0003 is for the new card after a loss. Other keys on the old pair stay there until the person replaces them too, each as a goal of its own.
13. The person names the day on which the old key ends, also for a key that they brought along. ritueel does not end it while something still depends on it (record 0007, rules 5 and 8).
14. Below a new main key of a GPG key, also after a lost root card, new day-to-day keys are made on new day-to-day cards (record 0008, rules 26 and 33). The keys on the old ones are not overwritten. A signing key in the cloud or in a file stays, and the new main key binds it after a new request.
15. Below a new certificate root, each service sends a new request over its same key. Every machine that trusts the old root needs the new root certificate before the old root ends. ritueel cannot see this and says so.

## Why

A person who wants to sign their work and a team that wants certificates for its servers have almost no question in common.

A place that fits today may not fit in three years: a team gets a cloud account, or leaves one. One procedure to replace means one thing to learn.

Two kinds of place at the same time left open which key signs in which year.

A published key and a standby give the users of a software one fingerprint. The standby in the keyring file means that the loss of one card surprises nobody who has the file.

Proposal: [#233](https://github.com/opwerm/ritueel/issues/233).

## What it costs

- The engine has to prepare root cards in the bundle of a certificate root, and to make that root without an OpenPGP key. Neither is built.
- Each key made as a goal of its own takes a row of a card pair, and a pair serves four bundles.
- A replacement takes weeks, because others have to learn the new key first.
- A root in the cloud depends on one provider.
- A new main key of a GPG key, and a lost root card, cost new day-to-day cards as well.
- Every pair of places needs a test.
- A stolen copy of a root file cannot be seen, and every machine that trusts the root pays for it.

## Roads not taken

- **One way with the question "a person or a company".** Fewer screens to build, but a person with a home network also needs certificates, and every question has to fit both.
- **One bundle for all keys of a person.** One folder, but it changes a fixed format and puts keys with different lives into one history.
- **Copying the key into the new place.** Nobody would have to learn a new key, but copies stay behind, and a card or a cloud service gives no key out.
- **A procedure for each pair of places.** Each could be a little shorter, but they drift apart.
- **Cards and cloud together for good.** It survives the loss of either, but it doubles the work of every year and leaves open which key signs.
- **A root in a file for practice only.** The safest, but it left a company the choice between cards and one cloud provider.
- **Two equal published main keys for software.** No standby to explain, but users see two fingerprints for one project.
- **Replacing only after an event from a list.** It protects others from needless changes, but a person who wants to leave a provider has to name a false reason.
- **New keys on the same two root cards.** No cards to buy, but the reason to replace is often the cards.
- **New day-to-day keys over the old ones, on the same card.** No cards to buy, but a card has one place for each of its three keys, so the old key is gone at that moment and old mail is read from the backup only.
- **A locked file opened only in the offline system.** The safest for a key that can be copied, but that system is not built and has no app, so nobody could use the file.

## Not yet proven or only proposed

- **Not yet proven.** A real root key in a locked file, made and opened on the normal computer. Built today are a test root in a file and a person's own key that they brought along ([#1](https://github.com/opwerm/ritueel/issues/1)).
- **Not yet proven.** Every replacement except the one from a person's own key in a file to two cards ([#5](https://github.com/opwerm/ritueel/issues/5)).
- **Not yet proven.** A root in a cloud key service ([#4](https://github.com/opwerm/ritueel/issues/4)). A person's own account needs its roles written down first ([#49](https://github.com/opwerm/ritueel/issues/49)).
- **Not yet proven.** A GPG key for software with a published key and a standby, and how package tools read its keyring file ([#13](https://github.com/opwerm/ritueel/issues/13)).
