---
title: Revocation material
description: The revocation signatures and removal authorisation made when a root key is born, where they are written and refused, how to make and check one later.
sidebar:
  order: 12
---

*Partly built. The package `internal/openpgp` builds the revocation signature and the binding of a subkey. The `apply` of an adoption writes the revocation files, one for each reason, encrypted, into the key directory, and their digests into `root.json` and the ceremony record; the first `apply` of an x509 test root writes the removal authorisation into the key directory. The birth of main keys on root cards and of a company's root on two cards write their files into the folder of `--revocation-dir`. Not built: the key stores in a cloud, in 1Password and in a keyring, signing a revocation later, `check material`, and `revoke` but for [a person's primary born on a card](/reference/cli/#revoke-for-a-persons-key), [the primary that a person brought along](/reference/cli/#end-the-main-key-that-you-brought-along) and [a company's root key on a root card](/reference/cli/#revoke-for-a-companys-root-key). This is the page that [record 0007](../decisions/0007-changing-and-losing-a-root.md) leaves for the format and the commands; the code is [issue #69](https://github.com/truvity/ritueel/issues/69), in M2, with the roots of [issue #48](https://github.com/truvity/ritueel/issues/48). The ideas are taught in [Revoke](/learn/revoke/).*

A revocation made after a primary key is lost cannot be made at all. So ritueel makes the revocation signatures when the key is born, for every OpenPGP primary key it creates: the primary of each root key, and, when it adopts a person's own primary, that primary ([issue #18](https://github.com/truvity/ritueel/issues/18)). For the same reason every root key also makes its **removal authorisation** at birth, which lets it leave the set of root keys without signing ([below](/reference/revocation-material/#the-removal-authorisation)).

Revocation is covered with OpenPGP revocation signatures made in advance and kept apart, and with CRLs and root lists for X.509 ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rules 21 to 23; [record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 24).

## What is made

For each primary key, one **key revocation signature** (RFC 9580, section 5.2.1.11, type `0x20`) for each reason:

| Reason | Code | Made by default | What verifiers do with old signatures |
|---|---|---|---|
| Compromised | 2 | Yes | Distrust everything the key signed. |
| Superseded | 1 | Yes | Believe what was signed before the revocation. |
| Retired | 3 | Only if the wanted root file lists it | The same as superseded. |
| No reason | 0 | Only if the wanted root file lists it | Left to the verifier. |

The reasons listed in the wanted root file are added to the two that are always made. The default set is two reasons because the event cannot be known at birth: a key that is replaced is not the same as a key that is stolen, and a soft reason on a stolen key tells verifiers to believe a thief's backdated signatures ([Revoke](/learn/revoke/#reasons-matter)). A person's primary on a card that is lost, broken or stolen is revoked with `compromised`, never with the soft reason ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 13).

Each signature is version 4, SHA-384, over the primary's public key packet alone. Its hashed area holds the signature creation time (the ceremony time), the reason for revocation (the code and the word of the table), and the issuer fingerprint; its unhashed area holds the issuer key ID ([the packet rule](/reference/hand-off-contract/#issuer-key-id)). It is signed through the key store that holds the primary, so a card key takes a touch: one for each reason, counted in the plan.

There is no designated revoker ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 21). RFC 9580 deprecates the mechanism.

## Where it is written

| Key store of the root key | Where | Form |
|---|---|---|
| `piv`, `aws-kms`, and the `software` backends `onepassword` and `keyring` | The directory named by `--revocation-dir DIR`, required by every command that makes one. | One file for each reason, `<fingerprint>.<reason>.asc`: the signature packet, ASCII-armoured (RFC 9580, section 6.2) in [the form below](/reference/revocation-material/#the-armoured-form), so it can be printed. Mode `0600`. |
| `software`, backend `file` | The key directory, with the key files ([the bundle](/reference/bundle/#the-software-roots-key-files)). | `<label>.revocation.<reason>.pgp.age`, encrypted like the key files; a test root writes `<label>.revocation.<reason>.asc`. |

The first row is built for keys born on a root card (`piv`), and for no other store. For those births, ritueel refuses, with the code `revocation-dir` or `revocation-exists`, a directory that:

- is inside the bundle (`--dir`), or inside the work tree of the repository that holds it;
- does not exist, or cannot be written;
- already holds a file of the same name (`revocation-exists`): a revocation signature is never overwritten.

It never prints a revocation signature to the terminal, the transcript, a log or the ceremony record, and it does not record the path, which means nothing on another machine. The holder stores the files apart from the cards, in at least two places ([The history](/learn/the-history/#what-else-must-be-backed-up-and-where)).

## The armoured form

An armoured revocation file is one block of type `PGP PUBLIC KEY BLOCK` that holds the one signature packet and no key. GnuPG writes its own revocation certificates in this form, and `gpg --import` reads it. The lines have 64 characters and LF line ends, and the CRC-24 line is present. The one header that the block may carry is `Comment: TEST ONLY`, which a test root writes.

ritueel also reads the earlier type, `PGP SIGNATURE`, with the same checks. `gpg --import` does not read it as it is ([using a file by hand](#using-a-stored-file-by-hand)). ritueel rewrites no file. An encrypted file holds the binary packet, so it has no armour.

## What the bundle keeps

The **digest** of each signature: the SHA-256 of the binary signature packet, so that the armoured file, the encrypted file and the binary packet all check against it. At birth the digests are in `root.json` as `revocations`, an object from reason to digest, and in the ceremony record as a list of `{ "label", "reason", "sha256" }`. A signature made later by `apply` will add its entry to the ceremony record of that ceremony. The restore check reads the set from `root.json` and holds it to the ceremony record; `status` reads no revocation set.

## The removal authorisation

Changing the root keys requires every current root key, or a root key's stored removal authorisation ([the root list](/reference/root-list/#who-signs)). A root key that is lost or destroyed cannot sign the list that removes it, so it signs its consent in advance: when it is born, at the first `apply` or at the `apply` that adds it, its X.509 root key signs a statement over its own pin, in [the format of the root list page](/reference/root-list/#the-removal-authorisation). A revoke list carries it for every revoked key whose authorisation is stored, also when the key can still sign, so that a host that took a thief's list can take the list. It has no reason, no sequence and no expiry. A personal bundle, which has no X.509 key and no root list, makes none.

It is revocation material, and is handled like a revocation signature:

| Key store of the root key | Where | Form |
|---|---|---|
| `piv`, `aws-kms`, and the `software` backends `onepassword` and `keyring` | `--revocation-dir DIR` (built for keys on a root card), with the revocation signatures. | `<x509_spki_sha256>.removal.jws`, the compact JWS as text. Mode `0600`. |
| `software`, backend `file` | The key directory. | `<label>.removal.jws.age`, encrypted like the key files; a test root writes `<label>.removal.jws`. |

The same refusals apply (`revocation-dir`, `revocation-exists`), it is never printed, and the holder stores it apart from the cards with the revocation signatures. The bundle keeps its digest, the SHA-256 of the JWS text, in `root.json` as `removal_sha256`, and the ceremony record lists it in `revocations` as `{ "label", "reason": "root-removal", "sha256" }`. Its signature is one of the plan's, of kind `root-removal`, and on a card it takes a touch.

`revoke` attaches it to the list that removes the root key whenever it is stored, also when that root key can sign the list ([root transitions](/reference/transitions/#revoking-a-root-key)). Anyone who holds it and the other root keys can remove that root key from the set, and it is public once that list is published, so it is kept with the same care as the revocation signatures until then.

## Making one later, and checking one

Not built: making a signature later, and `check material`. The restore check reads the revocation files of a copy of the key directory instead ([drills](/reference/drill/#the-restore-check)).

| Command | Does | Needs a person |
|---|---|---|
| The reason in the wanted root file, then `ritueel apply --revocation-dir DIR` | A ceremony, with the plan, the confirmation and the ceremony record: signs one more revocation signature while the root key and its PIN still exist, and writes it as above. Proposed: it can also sign the removal authorisation again. | Yes |
| `ritueel check material FILE` | Reads a stored file, armoured or binary, and prints only the verdict: well formed, type `0x20` and the reason, or a removal authorisation and its pin; the issuer; and whether its digest is the bundle's. It signs and writes nothing. | No |

`check material` exits 0 when the file is a revocation signature of a primary, or a removal authorisation of a root key, in the bundle with the digest the bundle holds, and 3 with the code otherwise: `revocation-invalid` (not a revocation signature or removal authorisation, or one that does not verify), `revocation-mismatch` (a different digest), `reason-unknown`. A missing file is a refusal of the caller's, not a pass. The restore check holds each revocation file of a copy of the key directory to the same judgement, and the digest the bundle records ([drills](/reference/drill/#the-restore-check)).

## Using one

`revoke` is the one command that uses stored material: it checks the revocation signature and the removal authorisation, as `check material` does (a root key that can sign and has lost its authorisation is the one exception: `revoke` goes on and warns that the list names no key; that exception is not built, and the built `revoke` refuses), and attaches the authorisation to the new root list ([root transitions](/reference/transitions/#revoking-a-root-key)); the revocation signature is published beside the keyring package (record 0009, rule 18). For a person's primary born on a card there is no removal authorisation and no keyring package: `revoke` writes the trust set with the revoked certificate ([the steps](/reference/personal-openpgp/#when-the-published-primary-is-lost)). For the primary that a person brought along it does the same, and opens the encrypted file in the key directory itself, with the passphrase of the adoption. The guide is [Revoke a key](/guides/revoke-a-key/).

## Using a stored file by hand

GnuPG must already have the public key. Then run the command for your file, and publish the public key again.

| Your file | Command |
|---|---|
| `<label>.revocation.<reason>.pgp.age` | `age -d FILE \| gpg --import` |
| An `.asc` file whose first line is `-----BEGIN PGP PUBLIC KEY BLOCK-----` | `gpg --import FILE` |
| An `.asc` file whose first line is `-----BEGIN PGP SIGNATURE-----` | `gpg --dearmor < FILE \| gpg --import` |

`age` asks for the passphrase of the key files.

## Follow-ups

- The signing, the files, the refusals, the reasons in the wanted root file and `check material` ([issue #69](https://github.com/truvity/ritueel/issues/69)).
- The two reasons for the root primaries at the first `apply` ([issue #48](https://github.com/truvity/ritueel/issues/48)).
- The removal authorisation at the first `apply` and when a root key is added, with the root list that reads it ([issue #14](https://github.com/truvity/ritueel/issues/14), [issue #13](https://github.com/truvity/ritueel/issues/13)).

## Standards

| Standard | Used for |
|---|---|
| [RFC 9580](https://datatracker.ietf.org/doc/html/rfc9580) | The key revocation signature (sections 5.2.1.11 and 5.2.3.31), the escrowed revocation (section 13.9) and the armour (section 6.2). |
| [RFC 7515](https://datatracker.ietf.org/doc/html/rfc7515) | The removal authorisation, a compact JWS. |
