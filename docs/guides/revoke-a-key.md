---
title: Revoke a key
description: Revoke a compromised or lost key with the pre-made OpenPGP revocation signature or a CRL for an X.509 intermediate, and publish trust files without it.
sidebar:
  order: 5
---

*Mostly not built yet. This page is the plan that `ritueel revoke` will follow, and the plan for the revocation signatures that the first `ritueel apply` will make. Two parts are built, and proven with test keys only: [`revoke` of a person's primary born on a card, and of the subkeys of a lost day card](/reference/cli/#revoke-for-a-persons-key). A third is built, and tested on simulated cards only: [`revoke` of a company's root key](/reference/cli/#revoke-for-a-companys-root-key). A fourth is built, and tested with test keys only: [the end of the main key that you brought along](/guides/main-keys-on-cards/#end-the-old-key). For a lost day card, follow [these steps](/guides/main-keys-on-cards/#a-day-card-is-lost). Read [Revoke](/learn/revoke/) first.*

## What you start with

- The reason, chosen honestly: a hard reason (`compromised`) or a soft one (`superseded`, and `cessation` for an X.509 intermediate only; [record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 13).
- For an OpenPGP key: the revocation signature made at creation, from its place apart from the card.
- For an X.509 intermediate: the card of each root key that issued one of its certificates which has not expired.

## Revoke an OpenPGP key

1. **Fetch the revocation signature** for your reason from its stored place, and run `ritueel check material FILE`. Result: you hold the right file, and ritueel has printed nothing of it. Use the *compromised* file if the key may be in another's hands, and the *superseded* file if it was safe and has been replaced ([Revoke](/learn/revoke/#reasons-matter)). For a person's main key on a card that is lost, broken or stolen, always use *compromised* ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 13).

   **Use it in GnuPG** (this works today). GnuPG must have the public key. For the encrypted file of an adoption, run `age -d A.revocation.compromised.pgp.age | gpg --import` and type the passphrase of your key files. [Other files](/reference/revocation-material/#using-a-stored-file-by-hand) have their own command. Result: GnuPG shows the key as revoked.
2. **Publish it:** to your key directory or website, and to the places people look for your key. To the keyservers that `ritueel keys publish` uses, `ritueel keys publish --revocation FILE` sends it; all of this is proposed: the flag, the second kind of server, the stricter typed confirmation, and that it is never sent from a scheduler.
3. **For a primary, or a subkey revoked as *compromised*, publish a keyring package without the key.** `ritueel revoke KEY --reason REASON --material FILE` (`--reason` and `--material` are proposed) writes the keyring file without the key; then your pipeline builds the package. Result: apt users, whose `gpgv` ignores revocation signatures, are protected when the package arrives. A subkey retired as *superseded* stays in the package with its revocation inside ([record 0009](../decisions/0009-release-keys-and-the-keyring.md), rules 18 and 19).
4. **Tell people** which fingerprint to stop trusting, and which to trust.

## Revoke an X.509 intermediate

1. `ritueel revoke NAME --reason compromised` (`--reason` is proposed). It needs the card of each root key whose CRL gets an entry. Result: those root keys sign new CRLs listing the certificate.
2. **Publish the CRLs** with the next trust sequence. Clients that load them reject the certificate.
3. **Issue a replacement** if one is needed: see [Rotate a key](/guides/rotate-a-key/).

## Revoke a root

For a root key that is lost, stolen or compromised, use [A lost root card](/guides/lost-root-card/#steps-for-a-companys-root): `ritueel revoke KEY --reason compromised --material FILE --removal FILE` ([the checks](/reference/transitions/#revoking-a-root-key)). Revoke it, do not retire it. The revoke list carries the key's removal authorisation, also when the key can still sign, and only a list that names every key it removes lets a host that took a thief's list at a high sequence take the key off its list ([the way back](/reference/root-list/#how-a-host-reads-it)). In the design, if the authorisation is lost and the key can still sign, `revoke` goes on and warns that the list names no key and heals no host that took a thief's list. That is not built: `revoke` refuses without the authorisation.

## How you know it worked

- `sqv` with the new keyring and the revocation refuses a signature by the revoked key.
- `gpgv` with the new keyring refuses it because the key is gone. Do not rely on `gpg --verify`'s exit status for this check.
- A client with the new CRL refuses the revoked certificate.

## Drill

Revoke a software test key and check each verifier in "How you know it worked". Then do it once with a rehearsal card whose revocation signature is in its stored place. The drill report says how long it took from decision to refusal.
