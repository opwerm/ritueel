---
title: Guides
description: Step-by-step procedures for the ceremonies and transitions of ritueel, each with a drill on test keys, in the order a holder meets them.
sidebar:
  label: Overview
  order: 0
---

A guide walks through one procedure step by step, with the result of each step and a drill on test keys. Only [part of ritueel is built](/reference/cli/#built-so-far); some of the ritueel commands in the guides are built and the rest are planned. The guides say *how*; the pages under [Learn](/learn/) say *why* and *when*, so read the matching Learn page first if a step is not clear.

| Guide | When | Learn first |
|---|---|---|
| [Prepare a root card](/guides/prepare-a-root-card/) | Once for each new card, before anything else: its PIN, then the adoption that replaces its PUK and management key. | [Several keys, one root](/learn/two-roots/) |
| [A company's root on two cards](company-root-on-two-cards.md) | Once, for a company whose two root keys are born on the cards. Built; proven with test keys only. | [Several keys, one root](/learn/two-roots/) |
| [Make a recovery pair for backups](make-a-recovery-pair.md) | Once, when your backups need a recovery key before the company's root exists. Built; tested with test values only. | [Several keys, one root](/learn/two-roots/) |
| [Prepare the cloud root](/guides/prepare-the-cloud-root/) | Once, for a company on a cloud key service: the account, the admin role, the ceremony role and the break-glass principal. | [What a key store can prove](/learn/what-a-store-can-prove/) |
| [Adopting the roots](/guides/root-adoption/) | Once, at the start: the real roots on two cards or in a cloud account, and the adoption drill that comes first. | [The life of a root](/learn/life-of-a-root/) |
| [Re-sign every year](/guides/re-sign-yearly/) | Every year: the same keys, a new validity. | [Re-sign](/learn/re-sign/) |
| [Rotate a key](/guides/rotate-a-key/) | On an event, such as an advisory that affects the key; a key in software also after at most three years. | [Rotate](/learn/rotate/) |
| [Revoke a key](/guides/revoke-a-key/) | A key is compromised, or retired for good. | [Revoke](/learn/revoke/) |
| [A lost root card](/guides/lost-root-card/) | A root card is lost, stolen or compromised. This is the recovery guide. | [Recover](/learn/recover/) |
| [Back up and restore](/guides/back-up-and-restore/) | After every change, and as a drill once a year. | [The history](/learn/the-history/) |
| [Run a drill](/guides/run-a-drill/) | Once a year and before the real thing: a walk-through on test keys and the restore check. | [The history](/learn/the-history/) |
| [After a ceremony](/guides/after-a-ceremony/) | After every ceremony: what ritueel prints, and what to do with it. | [What a ceremony is](/learn/ceremonies/) |

## Using OpenPGP in practice

Your daily subkeys, put to work. Each of these uses the tools you have today; ritueel can [make them on a test card](/guides/personal-openpgp/#make-a-key-on-your-day-to-day-card). ritueel is early: its first version is an unsigned pre-release.

| Guide | When | Learn first |
|---|---|---|
| [Your own OpenPGP key](/guides/personal-openpgp/) | You want a primary key offline and daily subkeys on a card. | [OpenPGP custody chain](/learn/chain-openpgp/) |
| [An authentication subkey for SSH](/guides/openpgp-ssh-authentication/) | You want to log in to servers with a key on a card. | [OpenPGP custody chain](/learn/chain-openpgp/) |
| [Sign git commits and tags](/guides/openpgp-sign-git/) | You want commits and tags shown as verified. | [OpenPGP custody chain](/learn/chain-openpgp/) |
| [Sign software and releases](/guides/openpgp-sign-releases/) | You publish downloads that users should be able to verify. | [OpenPGP release keys](/learn/openpgp-release-keys/) |
| [OpenPGP or Sigstore](/guides/openpgp-and-sigstore/) | You are choosing how to sign, or want both. | [Custody chains compared](/learn/custody-chains/) |

## Keys under your intermediate and your SSH CA

Advice for the team that runs the issuing system. ritueel makes none of these keys, and nothing in them binds anyone.

| Guide | When | Learn first |
|---|---|---|
| [Leaf keys under your intermediate](/guides/leaf-keys/) | You issue server, service or client certificates under a ritueel intermediate and choose their key type and lifetime. | [Private PKI](/learn/chain-private-pki/) |
| [SSH host and client keys under your SSH CA](/guides/ssh-host-and-client-keys/) | You sign host and user certificates with an SSH CA key and choose the keys they certify. | [SSH](/learn/chain-ssh/) |
| [PostgreSQL with CloudNativePG under your private PKI](/guides/postgresql-with-cloudnativepg/) | You run PostgreSQL with CloudNativePG and want its certificates from your own issuing system. Read, not run. | [Private PKI](/learn/chain-private-pki/) |

More guides follow, one for each transition between key stores ([issue #19](https://github.com/truvity/ritueel/issues/19)). The drills are tracked in [issue #20](https://github.com/truvity/ritueel/issues/20).
