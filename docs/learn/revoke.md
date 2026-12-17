# What does revoking a key do?

Revoking is the emergency exit. It declares a key untrustworthy now, whatever date its certificate says. You use it when a key is compromised or lost, or when a key was retired and old signatures should still be believed.

This page assumes the [basics](what-is-a-root.mdx#keys-from-zero) and [the custody chain](custody-chain.md).

## Make it before you need it

You cannot make a revocation at all after a key is lost. A revocation made in a hurry is made on the worst day of the year. So you prepare the material when the key is born:

- **OpenPGP: a revocation signature** for the primary key, made at creation and stored apart from the card, in at least two places. With it you can revoke the primary key even if its card and PIN are gone.
- **X.509: the means to publish a list that leaves the key out.** The root key that issued an intermediate signs a *certificate revocation list* (CRL) that revokes it. Two things together revoke a root key. One is a root list without it, signed by the surviving keys with its removal authorisation attached. The other is a CA bundle without it.

A root with more than one key has this material for each key. [Several keys, one root](two-roots.md#moving-and-mixing) shows how a key is added, moved, retired and revoked.

## Reasons matter

| Reason | Meaning | What verifiers do with old signatures |
|---|---|---|
| **Compromised** (a hard reason) | The key was stolen or may have been. | Distrust everything it signed, before and after. |
| **Superseded** or **retired** (a soft reason) | The key was safe and has been replaced. | Believe signatures made before the revocation. |

Choose honestly. A soft reason on a stolen key tells verifiers to believe a thief's backdated signatures.

For a subkey, measured on throwaway P-384 keys: after a "superseded" revocation, `sqv` accepts signatures dated before it and rejects later ones. In contrast, `gpgv` accepts all. After expiry, `sqv` and `gpgv` accept earlier signatures. `git verify-tag` fails for a revoked and for an expired key alike.

## How to make an OpenPGP revocation certificate

Make one on demand:

```
gpg --gen-revoke <fingerprint>
```

It takes effect only after you import it and publish the result.

GnuPG writes one automatically when this command makes a key:

```
gpg --quick-gen-key
```

The file is `openpgp-revocs.d/<fingerprint>.rev` in the GnuPG home, with the reason "no reason". Its first line is prefixed with a colon, so it cannot be imported by accident. Anyone who holds the file can remove the colon and publish it. So store it like a key.

Sequoia writes an emergency revocation certificate by default when it makes a key:

```
sq key generate
```

To make one with a reason:

```
sq key revoke
```

The reason codes are: 0 no reason, 1 superseded, 2 compromised, 3 retired. On *compromised*, all signatures by the key are suspect. On *superseded* or *retired*, old signatures stay valid (RFC 9580, section 5.2.3.31). Make one certificate for each likely reason. Keep them all apart from the signing machine.

There is no designated revoker, because RFC 9580 forbids generating one. The replacement is a revocation certificate kept in escrow. It may be split into shares.

## What a revocation reaches

A revocation is only as good as the verifier that reads it.

| Verifier | What happens |
|---|---|
| Sequoia (`sqv`, `sq`) | Rejects a revoked key. |
| `gpg` | Marks the key revoked but, measured on 2026-11-01, still reports a good signature. |
| `gpgv` and apt | Ignore the revocation. |
| An X.509 client | Honours a CRL only if it loads one; many do not, so short lifetimes matter more than CRLs. A public CA that issues CA certificates must publish a new CRL at least every 12 months (Baseline Requirements, read 2026-11-01). |

So for apt users **the effective revocation is a new keyring package without the key.** They are protected only when it arrives. The numbers and versions are in [OpenPGP release keys](openpgp-release-keys.md#revocation).

Never treat the exit status of this command as a trust decision:

```
gpg --verify
```

## The steps, in outline

1. **Decide.** What is revoked, and for what reason.
2. **Revoke at the source.** The revocation signature, or the CRL, or the root list without the key.
3. **Publish new trust files without the key:** the CA bundle, the keyring package.
4. **Replace what chained only to it.** See [recover](recover.md).
5. **Record it,** with what outsiders now see.

## In ritueel

Much of this is not built yet: see [Not built yet](#not-built-yet).

In the design, `revoke` revokes a key now. It reads no [wanted file](../glossary.md) or plan. It runs outside `apply`.

In the design, the first `apply` makes the OpenPGP revocation signatures for every primary key, one for each of two reasons (compromised and superseded). It writes them to a place you name outside the bundle. It keeps only a digest of each.

In the design, this command says if a stored file is right:

```
ritueel check material
```

Part of it is built ([the formats](../reference/revocation-material.md)). The steps and a drill are in the [guide](../guides/revoke-a-key.md).

## Not built yet

- `revoke`.
- `ritueel check material`.
- The first `apply` making revocation signatures for every primary key. So far only the adoption of a person's own OpenPGP key writes them.

## Sources

- Subkey behaviour: measured 2026-11-10 with GnuPG 2.4.7, `sqv` 1.3.0 and git 2.47.3 on throwaway P-384 keys. [The note](../research/openpgp-subkey-retirement-2026-11-10.md).
- Certificate from `gpg --quick-gen-key`: measured 2026-11-01, GnuPG 2.4.8.
- `gpg` and a revoked key: measured 2026-11-01.
- New CRL every 12 months for a public CA: Baseline Requirements, read 2026-11-01.

Checked against the repository: 2026-12-17.
