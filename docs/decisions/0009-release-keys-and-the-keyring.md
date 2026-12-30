# 0009 — Release keys are the root primaries; the keyring is a file that ritueel makes and a pipeline packages

**Status:** Accepted; amended by 0019, 0031, 0032
**Date:** 2026-11-13

## Decision

1. The OpenPGP primaries of the release keys are the keys of the OpenPGP root: one primary for each key of the root, on a root card or in the cloud. Each is certify-only, version 4, ECDSA P-384 with SHA-384, valid about three years and extended at each use.
2. Every release primary carries the project's release address and no person's name. No personal key certifies a primary.
3. Version 6 keys come when `gpg` in Debian stable and in the oldest supported RHEL can read them. This is checked at each stable GnuPG release.
4. A company root's user ID carries a release-root name and the release address. A user ID can be added and revoked; only published copies cannot be withdrawn.
5. The release primary's user ID, the release address, is changed the same way as a person's: adding and retiring a user ID of an OpenPGP primary is a ceremony ([record 0008](0008-a-persons-own-key.md), rule 16). The primary stays, and so does the trust in it.

6. The holder of an intermediate makes a signing-only subkey where it lives. The subkey request back-signs for every active primary, so any active primary can bind it.
7. The primary that signs in that year binds the subkey for about 13 months. Each yearly ceremony re-signs the binding.
8. Every signature ritueel writes, and every back-signature it accepts, carries the Issuer Fingerprint subpacket (hashed) and the Issuer Key ID subpacket (unhashed). The test matrix imports every certificate into the oldest gpg that ritueel supports.
9. A release subkey in the cloud is replaced only on an event, with no calendar. A release subkey in a file is replaced on an event or at most every three years; three years is the upper limit for a release subkey in a file. No shorter expiry is used as a second line of defence: the 13-month bindings and the root extension bound how long an unrevoked key stays usable.
10. The release subkey may be temporary: a cloud KMS signing key in the production account, with exactly one signer, the release workflow. The workflow reaches the key through OIDC to the cloud and a small signer program that uses `kms:Sign`. This lasts until the requester system signs natively.
11. The temporary release subkey is bound for 13 months. It is revoked as superseded from the day the new subkey is in use. The 13 months is the binding, not a calendar for the key; the key is replaced on that event (see the no-calendar rule, [record 0002](0002-where-a-key-lives.md), rule 16).
12. The proof of a ritueel release is the checksum file `SHA256SUMS`, signed by a release subkey that the project's root binds, with a keyless cosign signature beside it. The release subkey is named `ritueel-release-<year-month>`.
13. The release subkey signs the checksum file only, never a git tag. There is no personal signature of the maintainer.

14. No release is signed before the gate. The first signed release (M5) follows the birth of the project's root on root cards: its keys born and attested, their revocation signatures stored apart, the rehearsals on test cards passed before the birth, and the two checks of rule 29 run. No adoption of a cloud root is needed first.
15. There is no provisional software primary, no bootstrap key and no release signed by a person's key.
16. The release chain is: an unsigned release candidate, then the personal key rebuilt, then the company's OpenPGP key, then the company's key signs ritueel's release.

17. A revocation signature is published for the users who read it (gpg, Sequoia). For a subkey, the primary that signs in that year makes it (rule 7). For a primary, it is the one made at its birth and stored apart.
18. What is revoked hard, a revoked primary or a subkey revoked as compromised, is dropped from the next keyring package. Its revocation signature is published beside the package, not in it. For apt users, the new package is the revocation.
19. What is retired softly, a subkey superseded or retired, stays in the package with its revocation inside, and its old signatures stay valid. Expired subkeys also stay, because a signature is judged at its own time.
20. The exit status of `gpg --verify` is never a trust decision. The guides say to use `sqv`, or `gpg --status-fd` and reject `REVKEYSIG`.
21. The keyring is a file that ritueel makes. For every active primary it holds the complete public certificate: the primary, the release identity, its self-signatures, the subkeys bound with their bindings, and the soft revocations. It holds nothing else: no encryption subkey, no third-party certification. One file carries every primary.

22. The release pipeline builds the package from the file (.deb, .rpm, plain files) and publishes it. It names the package `<name>-keyring` with the version `<year>.<sequence>`, where the sequence is the trust sequence.
23. ritueel does not build, sign or publish the package. The user's repository signs the package with the current subkey, so a package that adds a primary is signed by an old key.
24. Users verify with the keyring, never with one primary's certificate, because a subkey may be bound by any active primary.
25. In the first version the package goes in the user's own repository. The fingerprints of the primaries are published on the project's site and in its security file.
26. The root's key is published in more than one place that would have to be broken into separately: a key server (ritueel's publish step sends the public key to two known keyservers or to the holder's own list, [record 0014](0014-ritueel-knows-two-keyservers.md)), the release page with the keyring file, and a "how to verify" page with the commands. The last two belong to the user's own pipeline; ritueel prints what to do.
27. Sigstore and build provenance are a complement to OpenPGP, never a replacement. RPM and DEB repositories, and some older systems such as Maven, still need OpenPGP. ritueel neither issues nor verifies provenance for a user's releases.
28. Nothing is done for old releases in the first version. A user keeps the keyring version of the time.

29. Before the first signed release, two checks are run: `apt` with `gpgv` on the affected Ubuntu and Debian releases, and `rpm` on RHEL 8 and 9 with an ECDSA key. If a verifier that users need refuses the key, a second primary of RSA-4096 is added to the keyring: a key of the OpenPGP root like the others, and the one exception to rule 1 in its algorithm.

30. The release workflow signs `SHA256SUMS` keylessly with cosign, in a job that holds `id-token: write` and no other permission. That job runs no code of this repository and no built binary, and checks the files against the digest from the build job first.
31. The result is one Sigstore bundle, named after the file it signs plus `.sigstore.json`. The publish job attaches it after it compares its digest with the one from the signing job.
32. A user pins the issuer `https://token.actions.githubusercontent.com` and the identity of `release.yaml` at a release tag. A pin that accepts a branch, another workflow or another repository is wrong.
33. From the first signed release on, no bundle means no release: if the keyless signature cannot be made, the release is not published, and the run is repeated later.
34. The keyless signature is a second check beside the OpenPGP signature. A pass of one never replaces a failure of the other. The keyring is the project's own trust, and the guides say to check it first.
35. The public log entry names the repository, the workflow and the commit, and cannot be withdrawn. The keyless signature begins with the first signed release (rule 14), and not earlier.

36. A recovery drill on the project's real root keys gets a date. The first signed release does not wait for it.

## Why

- A release is trusted because its signature verifies against a key the user already holds. The root primaries are used once a year, so a signer works with a subkey that a primary has bound, and any active primary can bind it. ritueel's scope ends at files: it makes the keyring file, and a pipeline packages it. Hard revocation must reach tools that cannot read a revocation signature, such as gpgv and apt, so the new package is the revocation.
- Version 4 and ECDSA P-384 stay because the verifiers decide, and not the standard. RFC 9580 asks for version 6 keys and calls version 4 deprecated, but `gpg` 2.4.8 and `gpgv` refuse version 6, so a user of Debian 12 or Ubuntu 22.04 could not verify (rule 3). P-384 is the largest curve that a PIV slot, the OpenPGP applet and the cloud key store all hold, and the one tested with every verifier the project ran.
- Two verifier gaps are not measured (rule 29). The upstream source of the `rpm` of RHEL 8 and 9 has no ECDSA verification (RHEL's own patches were not read). The `gpgv` path of `apt` 2.7.13 and later has a list of algorithms for the future (`>=rsa3072,ed25519,ed448`) that leaves out the NIST curves; as of 2026-11-13 it only logs a notice.
- The keyless signature adds a second proof that shows which workflow of which repository built the release, checked by services that are not the project's keys (rules 30 to 35). It stands beside the OpenPGP signature and not instead of it, because package managers read OpenPGP and the project's own trust is its keyring.

## What it costs

- No release is signed until the root is born on cards and the rehearsals have passed (rule 14).
- The first release goes out before the way back has been tried on the real keys (rule 36).
- A package that adds a primary is signed by an old key.
- A late verifier has only the keyring version of the time: no historical package is built.
- The pipeline must follow the name and version rule of the package.
- The temporary key and its signer program must be built, then replaced by native signing.
- Two checks come before the first signed release, and a second primary to make, hold and extend if one of them fails (rule 29).
- A public service that can be down for hours can stop a release (rule 33).
- Cosign and its trust root change, so the guides must keep up.
- While the release key is the temporary cloud key of rule 10, both signatures trust the same release workflow, so the two checks are not independent until the project's own release key replaces the temporary one.

## Roads not taken

- **Sign releases with a primary, or with a person's key.** It needs nothing to bind, but a primary is used once a year, and a person's key puts a person in the chain.
- **A keyring with only the primary of the year.** It is smaller, but a lost card breaks verification at once.
- **Version 6 keys now.** It follows RFC 9580, but gpg cannot parse them, so apt users could not verify.
- **A fixed date for version 6 keys.** Predictable, but the verifiers decide and not the standard, and a date would break users on Debian 12 or Ubuntu 22.04 (rule 3).
- **RSA-4096 for the release keys now.** It is what the large distributions use and every verifier reads it, but it is slower and larger on a card and is a second algorithm next to P-384; it is the answer if a check of rule 29 fails.
- **Ed25519 keys.** They are shorter and are the GnuPG default, but P-384 is the one algorithm that every key store holds and that was tested with every verifier the project ran. A PIV slot can sign Ed25519, over the whole message and not a digest (measured by sluis on one YubiKey 5 Nano with firmware 5.8.0, at most 3,061 bytes through ykcs11, restated in [the research note](../research/yubikey-piv-speed-and-sharing-2026-11-13.md) and not repeated here).
- **A personal key certifies each primary.** It gives a path for people who trust the person, but release trust then rests on a key usually kept in software.
- **A shorter expiry for primaries and subkeys.** It bounds an unrevoked key further, but costs more ceremonies and keyring updates for a gain the 13-month bindings already give.
- **Keep a compromised subkey, with its revocation.** Old signatures stay checkable, but gpgv and apt would keep accepting the compromised key.
- **Drop expired subkeys.** The package is tidier, but good old signatures stop verifying.
- **The first release after the adoption of a cloud root and its drill, with cards added later.** The way back would be tried first, but every release would wait for a cloud key store, and the root would change once more when the cards join.
- **A recovery drill on the real root before the first release.** Stronger proof, but one more command to build before any release (rule 36).
- **A provisional software primary for the first releases.** Releases start sooner, but early users trust a copyable key and live through a transition with no purpose.
- **Sigstore keyless signing as the main mechanism.** There is no key to hold, but apt and rpm do not read it and trust moves to a public service; it is the second, additional way (rules 30 to 35), not the main one.
- **Release when the keyless signature failed.** The release goes out sooner, but it would carry one proof, and every instruction would need two cases.
- **GitHub attestations instead of a bundle.** The user needs one command, but the check goes through GitHub's store and uses the same services, so it adds no second anchor.
- **A personal signature of the maintainer on releases, or a tag signed with the maintainer's own hardware key from the first release.** There is nothing to build, but a person sits in the chain.
- **The release subkey also signs git tags.** It is one key for two jobs, and a tag signature would let the release workflow vouch for source it did not build.
- **A signing endpoint in the requester system's first version.** It would remove the temporary key, but none is planned.
- **One keyring package for each primary.** Each primary moves alone, but users install two, and a missing one looks like a bug.
- **ritueel signs the package.** It is self-contained, but it needs an online key that ritueel does not hold.
- **A historical keyring package for old releases.** It helps late verifiers, but it is one more package to build and keep trusted.
- **`release_address` required only when the bundle has an OpenPGP root.** A bundle with X.509 roots only would not carry an unused address, but the settings file's schema cannot express the condition, and the address is already there when an OpenPGP root is added later.

## Not yet proven or only proposed

- **Not yet proven.** The release workflow, the small signer program, the binding of the temporary release subkey and the keyless signature are not built yet ([#202](https://github.com/truvity/ritueel/issues/202)).
- **Not yet proven.** The dry run of the signing job on the public service has not been done ([#202](https://github.com/truvity/ritueel/issues/202)). It must show that the job works with `id-token: write` alone, the exact identity text of the certificate, that the bundle verifies with the network off, that the publish job attaches the file and refuses a changed one, and that a failed signing leaves no draft and the run can be repeated.
- **Not yet proven.** The project does not watch the public log for signatures made in its name ([#202](https://github.com/truvity/ritueel/issues/202)).
- **Not yet proven.** The two checks of rule 29 are not run yet: `apt` with `gpgv` on the Ubuntu and Debian releases that carry `apt` 2.7.13 or later, and `rpm` on RHEL 8 and 9 with an ECDSA key ([#25](https://github.com/truvity/ritueel/issues/25)).
- **Proposed.** Whether a well-known package repository (Maven Central) accepts a signing subkey under a certify-only primary is not known; its page says it can only verify against a primary key. A test comes before the first signed release ([#25](https://github.com/truvity/ritueel/issues/25)).
- **Proposed.** What the recovery drill of rule 36 does is not decided; [record 0007](0007-changing-and-losing-a-root.md), rule 24, keeps a drill that changes anything on test keys ([#30](https://github.com/truvity/ritueel/issues/30)).
- **Proposed.** Which primary signs in a year, and so binds the subkey (rule 7), when the OpenPGP root has a key on a card and a key in the cloud: the card of the year ([record 0007](0007-changing-and-losing-a-root.md), rule 16) names cards, and a cloud key has none ([#137](https://github.com/truvity/ritueel/issues/137)).
