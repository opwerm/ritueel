---
title: Reference
description: The specifications of ritueel, with the hand-off contract, root list, SSH CA key list, CRLs, cards, the cloud root, ceremony files, bundle and commands.
sidebar:
  label: Overview
  order: 0
---

Reference pages say exactly what a file, a message or a command is. The reasons are in the [decision records](/decisions/).

| Page | What it fixes |
|---|---|
| [Hand-off contract](/reference/hand-off-contract/) | What a system that holds intermediates sends and gets back, with test vectors. |
| [Commands](/reference/cli/) | The commands, their arguments and files, the shared flags, the exit codes and the JSON output. |
| [Keyring package](/reference/keyring-package/) | The name, version, files, contents, build and verify steps of the keyring package, and what older rpm support means. |
| [Signed root list and CA bundle](/reference/root-list/) | The root list's members and signature, how a host reads it, the CA bundle, with test vectors. |
| [Ceremony files](/reference/ceremony-record/) | The files of a ceremony folder: the plan and its digest, the attempt, the two journals, the ceremony record written last and the transcript. |
| [Root transitions](/reference/transitions/) | The state of a root key, adding, retiring and revoking it, with their checks, the cross-certificate and the OpenPGP vouch. |
| [Revocation material](/reference/revocation-material/) | The revocation signatures made at birth, where they are written and refused, and how to make and check one. |
| [Drills and the restore check](/reference/drill/) | The restore check and its report, the walk-through scripts, and when a drill is due. |
| [The guided mode and the local page](/reference/wizard/) | What the guided mode and the local page drive, how they stay one engine with the commands, and the security profile of the page. |
| [The software store](/reference/software-store/) | The encrypted file, 1Password and the OS keyring: how each is chosen, what it holds, refuses and warns. |
| [Personal OpenPGP](/reference/personal-openpgp/) | The personal bundle, the person's primary and the subkeys of the day-to-day cards. |
| [The bundle](/reference/bundle/) | The bundle's layout, how a file is written, what join does, the wanted files, the root certificate and primary profiles, and the software root's key files. |
| [SSH CA key list](/reference/ssh-ca-key-list/) | How an SSH CA key enters the list, its members and signature, how a host reads it, and the file for sshd, with test vectors. |
| [Root-signed CRLs](/reference/crl/) | The CRL each root key signs to revoke an intermediate: profile, cadence, how a relying party reads it, with test vectors. |
| [Cards](/reference/cards/) | The four kinds of card, the wanted card file and the card map, the rows of slots, the checks made on a card, the attestation files and the attestation bundle with its refresh step. |
| [The cloud root in AWS KMS](/reference/kms-root/) | The holder's roles, the `ritueel.yaml` block, the keys ritueel creates or adopts, the key policy, and the checks it makes. |
| [The role that signs releases](/reference/signing-role/) | What the role of a release workflow needs in AWS KMS, how its signing key looks, and what ritueel does not check. |
| [The trace area](/reference/trace-area/) | The partition with no file system that keeps the attempt and the journals of a ceremony on the stick: its layout, the trace record, how it is written and read after a cut, and the checks before the first write. |
| [The paper of a recovery key](/reference/recovery-paper/) | The lines, check digits and head of the paper that holds the ML-KEM half of a backup recovery key, with test vectors. |
| [The file of a recovery pair in software](/reference/recovery-software/) | The one file that holds both halves of a recovery pair under a passphrase, how to read it, and what it does not protect against, with test vectors. |
| [The list of owners and cards](/reference/owners/) | The two files in your home folder: the list of your owners and cards, and an unfinished plan. |
| [Glossary](/glossary/) | The fixed words of the design, the word a page uses where it differs, and the record that decides each. |
