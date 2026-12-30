# 0031 — ritueel itself signs a release with a signing key in the cloud

**Status:** Accepted
**Date:** 2026-12-30

## Decision

1. A command of `ritueel` signs one file with a signing key that lives in a cloud key service, and writes a detached OpenPGP signature. It is the signer program of rule 10 of [record 0009](0009-release-keys-and-the-keyring.md), for every holder of such a key. There is no second program.
2. The command takes only a signing key, never a root key or a main key. It opens no card and no bundle, and it makes, binds and ends nothing.
3. It is the one command that uses a key outside a ceremony. This amends rules 9, 10 and 13 of [record 0001](0001-what-ritueel-is.md) and rule 10 of record 0009.
4. Until the command is built, ritueel offers no signing key in the cloud.

## Why

Proposal: [#259](https://github.com/opwerm/ritueel/issues/259).

A key in a cloud key service signs only through a call to that service. Without a signer, a person can make such a key and the main key can sign for it, but nothing signs a release with it. Rule 7 of [record 0019](0019-a-gpg-key-and-a-certificate-root-are-two-ways.md) makes such a key a lasting choice for every holder.

One program is one thing to install, check and update, with one release. The same OpenPGP code writes the packets. What protects the key in a workflow is the role in the cloud account, which allows only this one key, and not the size of the program.

A signing key on a card needs no such command: GnuPG uses the card ([record 0008](0008-a-persons-own-key.md), rule 9).

## What it costs

- The whole program, with its card code, lies in the workflow, though the command never reaches it.
- ritueel gets one command that signs with nobody there.
- The scope of ritueel grows. A fault in the command reaches every release that it signs.
- A signing key in the cloud waits for this command.

## Roads not taken

- **A small second program.** Less code in the workflow, but two programs to test, release and keep in step.
- **A program in a repository of its own.** A clear border, but two releases to keep in step, and the OpenPGP code in two places.
- **Leave signing to another system.** Nothing to build, but a holder with ritueel alone could make a key that nothing signs with.
- **Signing keys on cards only.** Nothing to build, but a person has to be there for every release.

## Not yet proven or only proposed

- **Not yet proven.** The command. Nothing of it is built ([#42](https://github.com/opwerm/ritueel/issues/42)).
- **Proposed.** Before it signs, it reads the public key file. It refuses a key that is not bound as a signing key, has ended or is revoked ([#42](https://github.com/opwerm/ritueel/issues/42)).
- **Proposed.** The words of the command, its exit codes, and whether it also serves git in the place of `gpg` ([#42](https://github.com/opwerm/ritueel/issues/42)).
