# Revoke

**Revoking is the emergency exit.** It declares a key untrustworthy now, whatever date its certificate says. It is used when a key is compromised or lost, or when a key was retired and old signatures should still be believed. This page assumes the [basics](/learn/what-is-a-root/#keys-from-zero) and [the custody chain](/learn/custody-chain/).

## Make it before you need it

A revocation made after a key is lost cannot be made at all, and one made in a hurry is made on the worst day of the year. So the material is prepared when the key is born:

- **OpenPGP: a revocation signature** for the primary key, made at creation and stored apart from the card, in at least two places. With it the primary key can be revoked even if its card and PIN are gone.
- **X.509: the means to publish a list that leaves the key out.** An intermediate is revoked by a *certificate revocation list* (CRL) signed by the root key that issued it. A root key is revoked by a root list without it, signed by the surviving keys with its removal authorisation attached, and a CA bundle without it.

A root with more than one key has this material for each key. [Several keys, one root](/learn/two-roots/#moving-and-mixing) shows how a key is added, moved, retired and revoked.

## Reasons matter

| Reason | Meaning | What verifiers do with old signatures |
|---|---|---|
| **Compromised** (a hard reason) | The key was stolen or may have been. | Distrust everything it signed, before and after. |
| **Superseded** or **retired** (a soft reason) | The key was safe and has been replaced. | Believe signatures made before the revocation. |

Choose honestly. A soft reason on a stolen key tells verifiers to believe a thief's backdated signatures.

For a subkey, measured on 2026-11-10 with GnuPG 2.4.7, `sqv` 1.3.0 and git 2.47.3 on throwaway P-384 keys: after a "superseded" revocation `sqv` accepts signatures dated before it and rejects later ones, while `gpgv` accepts all; after expiry `sqv` and `gpgv` accept earlier signatures; and `git verify-tag` fails for a revoked and for an expired key alike ([the note](/research/openpgp-subkey-retirement-2026-11-10/)).

## How to make an OpenPGP revocation certificate

- `gpg --gen-revoke <fingerprint>` makes one on demand. It takes effect only after you import it and publish the result.
- `gpg --quick-gen-key` writes one automatically to `openpgp-revocs.d/<fingerprint>.rev` in the GnuPG home when it makes a key (measured 2026-11-01, GnuPG 2.4.8), with the reason "no reason". Its first line is prefixed with a colon so it cannot be imported by accident; anyone who holds the file can remove the colon and publish it, so store it like a key.
- Sequoia: `sq key generate` writes an emergency revocation certificate by default, and `sq key revoke` makes one with a reason.
- The reason codes are: 0 no reason, 1 superseded, 2 compromised, 3 retired. On *compromised*, all signatures by the key are suspect; on *superseded* or *retired*, old signatures stay valid (RFC 9580, section 5.2.3.31). Make one certificate for each likely reason, and keep them all apart from the signing machine.
- There is no designated revoker: RFC 9580 forbids generating one. The replacement is a revocation certificate kept in escrow, which may be split into shares.

## What a revocation reaches

A revocation is only as good as the verifier that reads it.

| Verifier | What happens |
|---|---|
| Sequoia (`sqv`, `sq`) | Rejects a revoked key. |
| `gpg` | Marks the key revoked but, measured on 2026-11-01, still reports a good signature. |
| `gpgv` and apt | Ignore the revocation. |
| An X.509 client | Honours a CRL only if it loads one; many do not, so short lifetimes matter more than CRLs. A public CA that issues CA certificates must publish a new CRL at least every 12 months (Baseline Requirements, read 2026-11-01). |

So for apt users **the effective revocation is a new keyring package without the key.** They are protected only when it arrives. The numbers and versions are in [OpenPGP release keys](/learn/openpgp-release-keys/#revocation). Never treat the exit status of `gpg --verify` as a trust decision.

## The steps, in outline

1. **Decide.** What is revoked, and for what reason.
2. **Revoke at the source.** The revocation signature, or the CRL, or the root list without the key.
3. **Publish new trust files without the key:** the CA bundle, the keyring package.
4. **Replace what chained only to it.** See [recover](/learn/recover/).
5. **Record it,** with what outsiders now see.

## In ritueel

`revoke` revokes a key now, outside `apply`; it reads no [wanted file](/glossary/) or plan. The first [`apply`](/glossary/) makes the OpenPGP revocation signatures for every primary key, one for each of two reasons (compromised and superseded), writes them to a place you name outside the bundle, and keeps only a digest of each. `ritueel check material` says if a stored file is right. All of it is planned ([the formats](/reference/revocation-material/)). The steps and a drill are in the [guide](/guides/revoke-a-key/).
