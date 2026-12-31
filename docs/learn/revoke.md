# What does revoking a key do?

Revoking declares a key untrustworthy now, whatever end date it has. You do it when a key is stolen or lost, or when you replaced a key and people should still believe its old signatures. It protects only those whose programs read it. This page assumes the [basics](what-is-a-root.mdx#keys-from-zero).

## Make it before you need it

After a main GPG key is lost, nobody can make its revocation. So you make the material when the key is born, and keep it apart from the key, in at least two places. OpenPGP calls the main key the primary key.

- **OpenPGP:** a *revocation signature* of the main key. With it you can revoke the main key, even if its card and PIN are gone. A lost subkey is simpler: the main key revokes it.
- **X.509:** the root revokes an intermediate with a signed *certificate revocation list* (CRL). A root key itself leaves in another way. You publish the trust files without it: the CA bundle, and in ritueel's design a signed root list.

A root with two keys has this material for each key.

## Reasons matter

| Reason | Meaning | What verifiers do with old signatures |
|---|---|---|
| **Compromised** (a hard reason) | The key was stolen or may have been. | Distrust everything it signed, before and after. |
| **Superseded** or **retired** (a soft reason) | The key was safe and has been replaced. | Believe signatures made before the revocation. |

Choose honestly. A soft reason on a stolen key tells verifiers to believe the thief's backdated signatures.

## Revoke a lost subkey

You need the main key for this. Open it in GnuPG:

```
gpg --edit-key <main key fingerprint>
```

Then select the subkey by its number in the list, revoke it and save. This example takes the first subkey.

```
key 1
revkey
save
```

An asterisk marks the selected subkey. If GnuPG asks to revoke the entire key, answer no: then no subkey is selected.

GnuPG asks for the reason. Then publish the public key again, everywhere people get it from.

## Prepare the revocation of a main key

GnuPG makes a revocation certificate each time it makes a new key. It is in the directory `openpgp-revocs.d` of the GnuPG home. A colon stands before the line that begins with five dashes, so nobody imports it by accident. Remove the colon before you use it. Whoever has this file can revoke your key, so store it like a key.

That file gives no reason, and Sequoia treats this as a hard one. While you have the key, you can make a file with a reason:

```
gpg --output revoke-compromised.asc --gen-revoke <main key fingerprint>
```

With Sequoia, always name an output file. Without it, the program can revoke the key in its own store at once.

```
sq key revoke --cert <fingerprint> --reason superseded --message "Replaced" --output revoke-superseded.pgp
```

Make one file for each likely reason. A file does nothing by itself. To use it, import it and publish the public key again:

```
gpg --import revoke-compromised.asc
```

## What a revocation reaches

A revocation is only as good as the program that reads it.

| Verifier | What happens |
|---|---|
| Sequoia (`sqv`, `sq`) | Rejects every signature after a hard reason. After a soft reason, it still accepts the earlier ones. |
| `gpg` | Marks the key as revoked, but still reports a good signature. |
| `gpgv` and apt | Ignore the revocation. |
| `git verify-tag` | Fails for a revoked key, and for an expired key too. |
| An X.509 client | Honours a CRL only if it loads one, and many do not. Short lifetimes matter more. |

So for apt users **the effective revocation is a new keyring package without the key.** They are protected only when it arrives. In a script, never take the exit status of this command as the decision:

```
gpg --verify
```

The guide to [signing a release](../guides/openpgp-sign-releases.md#check-that-it-worked) shows what to check instead.

## The steps, in outline

1. **Decide** what is revoked, and for which reason.
2. **Revoke** with the main key, the prepared file, or a CRL.
3. **Publish** the new files: the public key, the keyring package or the CA bundle.
4. **Replace** what depended only on the lost key ([recover](recover.md)).
5. **Write down** what you did and what outsiders now see.

## In ritueel

Today, when ritueel takes over a person's old GPG key, it writes one revocation file for each of two reasons: compromised and superseded. It encrypts them and keeps only their digests in its records.

To use one, GnuPG must have the public key. Then run this, type the passphrase of your key files, and publish the public key again:

```
age -d A.revocation.compromised.pgp.age | gpg --import
```

It writes such files also for the keys that it makes on root cards. `ritueel revoke` uses them for a person's main key, and revokes the subkeys of a lost day card. Both were tried with test keys only. It can also take a company's root key off the root list after one of its two cards is lost, tried on simulated cards only<span data-until="next-release">; 0.2.0 cannot</span>. In the design, a command also checks that a stored file is the right one. The details are in the [reference](../reference/revocation-material.md) and the [guide](../guides/revoke-a-key.md).

## Not built yet

- Revoking an intermediate, or an old main key that you brought along.
- Revoking the main GPG key of a project or a company.
- The command that checks a stored revocation file.

## Sources

- What verifiers do: measured 2026-11-01 with GnuPG 2.4.8, `gpgv` 2.4.9, `sqv` 1.5.0 and apt 3.2.0 ([release keys](openpgp-release-keys.md#revocation)). Subkeys and git: measured 2026-11-10 with GnuPG 2.4.7, `sqv` 1.3.0 and git 2.47.3 ([the note](../research/openpgp-subkey-retirement-2026-11-10.md)).
- The commands: [the GnuPG manual](https://www.gnupg.org/documentation/manuals/gnupg/OpenPGP-Key-Management.html) and [the manual page of sq](https://manpages.debian.org/trixie/sq/sq-key-revoke.1.en.html) 1.3.1, read 2026-12-25 and not run.
- The certificate that GnuPG makes by itself: measured 2026-11-01 with GnuPG 2.4.8.
- The reasons: RFC 9580, section 5.2.3.31.

Checked against the repository: 2026-12-25.
