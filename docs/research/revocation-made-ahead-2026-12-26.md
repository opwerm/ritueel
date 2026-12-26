---
title: A revocation made ahead as "superseded" does not hold in sqv once the key has a newer self-signature (2026-12-26)
description: What gpg, gpgv and sqv do with a primary key revocation made at the birth of the key, as superseded or as compromised. Measured on test keys.
sidebar:
  order: 26
---

## Question

A revocation of a primary key is made when the key is born, and published much later. What do `gpg`, `gpgv` and `sqv` then do, with the reason "superseded" and with "compromised"? Does a newer self-signature of the key change that?

## When

2026-12-26, about 03:34 UTC.

## Verdict

**Only "compromised" held in every case.** `gpg` and `gpgv` treated both reasons alike. `sqv` accepted later signatures again under "superseded", once the key had a self-signature newer than the revocation.

The revocations were made by `gpg`, not by ritueel. All keys were made for this run; no real key and no card was used.

## Method

| Tool | Version |
|---|---|
| GnuPG (`gpg` and `gpgv`) | 2.4.9, libgcrypt 1.12.4 |
| `sqv` | 1.5.0 (sequoia-openpgp 2.4.0, Nettle 3.10) |

`gpg` ran with `--faked-system-time`. `gpgv` and `sqv` ran on the real clock, which was day 800 of the time line. Day 0 is 2024-10-16.

| Day | What happened |
|---|---|
| 0 | The key B is born: a P-384 primary that only certifies, with one user ID, ending on day 1095. B certifies the key C. |
| 1 | B binds a P-256 signing subkey and a P-384 encryption subkey. |
| 100 | B certifies the key D. The subkey makes signature S1. |
| 700 | B signs its user ID again, with an end on day 1795. This is the **newer self-signature**. |
| 710 | The subkey makes signature S2. |
| 790 | The subkey makes signature S3. |
| 800 | The verifiers run. |

Each case was run twice: with a certificate that has no newer self-signature, and with one that holds both self-signatures. GnuPG's `--quick-set-expire` drops the older one locally, so it was merged back, as a published certificate keeps both.

The revocations were made with `gpg --gen-revoke`: version 4, type `0x20`, SHA-384, with an empty reason text. Three were made: "superseded" dated day 0, "compromised" dated day 0, and "superseded" dated day 300.

An observer with a key of their own signed B and gave it full owner trust. Then they imported the revocation.

## What the setup over- and under-counts

- **Not ritueel's packets.** ritueel writes the reason as text in its revocations. These have an empty text.
- **A P-256 signing subkey.** ritueel's subkeys are P-384, and an adopted key may sign with Ed25519.
- **One kind of newer self-signature:** a user ID signed again. That is the shape of an extension.
- **Both self-signatures.** A certificate that holds only the newest one was not tried.

## Numbers

### Signatures

"Accepts" for `sqv` is exit code 0. `gpg` and `gpgv` exit 0 in every case and report a good signature. For a revoked key they add the status `REVKEYSIG`.

| Revocation | Newer self-signature | `gpg` and `gpgv` 2.4.9, S1, S2, S3 | `sqv` 1.5.0, S1 (day 100) | `sqv`, S2 (day 710) | `sqv`, S3 (day 790) |
|---|---|---|---|---|---|
| None | no or yes | good | accepts | accepts | accepts |
| "superseded", day 0 | no | `REVKEYSIG` | rejects | rejects | rejects |
| "superseded", day 0 | yes | `REVKEYSIG` | rejects | **accepts** | **accepts** |
| "compromised", day 0 | no or yes | `REVKEYSIG` | rejects | rejects | rejects |
| "superseded", day 300 | no | `REVKEYSIG` | accepts | rejects | rejects |
| "superseded", day 300 | yes | `REVKEYSIG` | **accepts** | **accepts** | **accepts** |

`gpg` also shows the key, and both subkeys, as revoked in its listing. When `sqv` rejects, it says `certificate is revoked`.

### Encryption to B

Measured with `gpg` only. `gpgv` and `sqv` do not encrypt.

| Revocation | `gpg` 2.4.9, trust model `always` | trust model `pgp` |
|---|---|---|
| None | encrypts | encrypts |
| Any of the three | refuses, `INV_RECP` | refuses, `INV_RECP` |

### What B had certified

The validity of C and D, as the observer's `gpg` sees it.

| Revocation | C (certified day 0) | D (certified day 100) |
|---|---|---|
| None | full | full |
| Any of the three | unknown | unknown |

The certifications still verify as signatures, and give no validity. A revocation dated day 300, after both certifications, did not keep them.

## What it means for ritueel

- **A lost card takes "compromised".** A revocation made at birth carries the birth date. Under "superseded", whoever holds the card could make a newer self-signature and have `sqv` accept signatures again. That last step is inferred from the dates, not measured with a self-signature made after publication. It is rule 13 of [record 0007](../decisions/0007-changing-and-losing-a-root.md).
- **A revoked primary certifies nothing in `gpg`,** with any reason. A key that it certified has to stand by another certification before the primary is revoked. This bears on the retirement of an adopted primary ([record 0008](../decisions/0008-a-persons-own-key.md), rule 23).
- **This is a primary key.** The older result for a subkey revoked as "superseded" stands as measured ([the note](./openpgp-subkey-retirement-2026-11-10.md)).

## What was not measured

- `sq`, rpm, apt's own checks, Thunderbird, other libraries and keyservers.
- The validity of certifications in Sequoia.
- A direct-key signature as the newer self-signature, and a new subkey binding or a new user ID.
- ritueel's own revocation packets, and an Ed25519 signing subkey.
- A signature made before day 0.

## Roads not taken

- **A revocation made anew, with a fresh date, at each use of the card.** The day 300 rows show that shape: it keeps older signatures only until a newer self-signature. It is also one more file to store each time.

## Open questions

None for the reason after a loss: record 0007, rule 13, decides it.

## Changes made

Throw-away test keys in throw-away `gpg` homes only.

## Raw logs

Not published. The script of the run is not in the repository either; the time line and the tables above are the record of it.
