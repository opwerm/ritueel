---
title: The file of a recovery pair in software
description: The one file that holds both private halves of a backup recovery pair under a passphrase, how to read it and write to the pair, with test values.
sidebar:
  order: 19
---

*The [birth of a company's root on two cards](/reference/ceremony-record/#the-plan-of-the-birth-of-a-companys-root) makes it (`internal/recoverypair`). It was made and opened in a [rehearsal on real cards](../research/rehearsals-on-real-cards-2026-12-27.md) with test keys; no real ceremony has been held. This is version 1 of the file. This page and the specifications it names are enough to write a reader again.*

A backup recovery pair is two private keys, an ECDH P-384 key and an ML-KEM-1024 key. A root card and a [paper](/reference/recovery-paper/) hold the halves of the card pairs. The pair in software has both halves in one file, and only a passphrase protects it.

## The file

An [age](https://age-encryption.org/v1) file with one passphrase recipient (`scrypt`). It is binary, not armoured. It is at most 8 KiB.

| Member of the header | Value |
|---|---|
| Stanzas | Exactly one, of the type `scrypt`. |
| Work factor | 18 as written. A reader takes 18 to 22. |

The passphrase follows the rule of every passphrase of ritueel. It is UTF-8 with at least 15 characters and at most 1024 bytes, with no control or format character.

## Where the two files are

The birth writes the closed file as `recovery-software.age` into the folder of `--revocation-dir`, never into the bundle. The public record is `roots/<label>/recovery-software-pair.json` in the bundle, under the first label of the birth.

The file may lie in a password manager. Its passphrase is written on paper, and never stored in that password manager. The passphrase is not any other passphrase of the run.

## The content

What the passphrase opens is one JSON object in canonical form ([RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)), with no line end. It is at most 4 KiB. It has these five members and no other. Byte strings are Base64 with padding.

| Member | Value |
|---|---|
| `version` | `1`. It is the version of this file, and not of the HPKE draft. |
| `mlkem1024_seed` | 64 bytes: the ML-KEM-1024 seed as FIPS 203 defines it, `d` then `z`. |
| `p384_private` | 48 bytes: the P-384 private key, big-endian, with leading zeros. It is from 1 to below the order of the curve. |
| `mlkem1024` | 1568 bytes: the ML-KEM-1024 encapsulation key of the seed. |
| `p384` | 97 bytes: the uncompressed point of the private key. |

The names and the encoding of `mlkem1024` and `p384` are those of the public record, `{ "version", "mlkem1024", "p384" }`.

Each half is made from random bytes of its own. The HPKE draft can derive both halves from one 32-byte seed. ritueel never makes, stores or uses that seed.

## Reading

1. Refuse a file over 8 KiB, and a header that is not the one above, before the passphrase is used.
2. Open the file with the passphrase.
3. Refuse content that is not canonical JSON, that has another version, or that has an unknown, missing or repeated member.
4. Refuse a member of another length, and a `p384_private` of zero or not below the order.
5. Compute both public halves from the private ones. Refuse the file when they differ from its members.
6. Compare them with a public record that you kept apart from the file. Refuse the file when they differ, or when the record has another version.

Only then use the keys. Wipe the content and the private keys afterwards.

## The recipient

A backup is closed to the pair with [HPKE](https://www.rfc-editor.org/rfc/rfc9180) and the KEM `MLKEM1024-P384` of the IETF drafts, as Go's `crypto/hpke` has it. The recipient is `mlkem1024` followed by `p384`, 1665 bytes. The private key is the two halves of the content, each used as it is.

## The plain age program

The `age` program opens the file with the passphrase and prints the content. It cannot use that JSON as an identity file. Another program has to take the two private halves and open the backup.

## What it does not protect against

- **A weak passphrase.** Whoever has the file can try passphrases offline, as fast as their machines allow.
- **A file inside its own backup.** The file must not lie only inside a backup that this pair opens. It could then not be read when it is needed.

## Test values

The [test vectors](https://github.com/opwerm/ritueel/tree/main/testdata/recovery-software) have a file with a TEST passphrase, its content, the public record and one message closed to the pair. A [second set](https://github.com/opwerm/ritueel/tree/main/testdata/recovery-software-leading-zero) has a `p384_private` that begins with a zero byte.
