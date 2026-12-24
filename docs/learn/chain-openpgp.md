# What does an OpenPGP custody chain look like?

OpenPGP has no certificate authorities. It has one identity, one primary key and several subkeys. The primary key stays offline and only certifies, and subkeys on a card do the daily work. How anyone learns that this identity is yours is a separate question.

This page assumes the [basics](what-is-a-root.mdx#keys-from-zero) and [the custody chain](custody-chain.md).

## The chain

| Link | Key | Held by | Lives in | Authority came from |
|---|---|---|---|---|
| Primary key | The primary key, set to *certify only*. | You. | Offline, in a key store only a ceremony reaches. | Self-certified when created. Its fingerprint is what people record. |
| Signing subkey | Signs commits, tags, releases, documents. | You. | A card used every day. | A binding signature from the primary key; renewed by re-signing the binding. |
| Encryption subkey | Decrypts what people send you. | You. | Made in software and loaded onto the card, with a wrapped backup. | The same. |
| Authentication subkey | Logs you in, for example to SSH servers. | You. | The same card. | The same. |

The primary key carries no daily duties: it certifies identities, binds subkeys, extends expiry and revokes. Setting it to *certify only* means no program can use it to sign a document. Each subkey does one job, so a break in one is limited to that job. The subkeys live on a card, so the daily key cannot be copied. The primary key lives where only a [ceremony](../glossary.md) reaches it.

See [root and intermediate](root-and-intermediate.md) for the split. See [OpenPGP release keys](openpgp-release-keys.md) for the case of a project that signs releases.

## How a verifier learns your fingerprint

A signature proves the key made it. It does not tell the verifier whose key it is. Four ways exist. You can combine them.

| Way | How it works | Good for | Weak because |
|---|---|---|---|
| **Web of trust** | People sign each other's keys after checking identity; a verifier follows signatures from keys it already trusts. | A community that meets and signs keys. | Few people maintain it; trust paths are hard to explain. It is a trust model and not a delivery channel: it does not tell a stranger where to get your key. The main public key server no longer distributes third-party certifications by default. |
| **A channel you already trust** | You publish the fingerprint where verifiers already go: your project's website over HTTPS, the release notes, a signed message. | One project, one fingerprint. | Only as safe as the channel. An attacker who changes the page changes the fingerprint. |
| **A keyring package** | Your distribution ships the public keys as a package that a package manager installs and updates. | Software releases. | Needs a package and a pipeline; a verifier must install it from a trusted place first. |
| **A key directory (WKD)** | A mail domain publishes the keys of its users at a standard address, found from the email address. | Email and mail-based identities. | Trusts the domain's web server and DNS. Its specification is still an Internet-Draft (version 22, July 2026), not an RFC. |

For software releases, ritueel recommends the keyring package and a fingerprint published on the project's site, and not the web of trust.

## Which version of OpenPGP

Publish **version 4** certificates today. Version 6 (RFC 9580) works with Sequoia-based tools only. The reasons: GnuPG 2.4 refuses to read a version 6 certificate, and the hosting platforms do not document support. See [OpenPGP release keys](openpgp-release-keys.md#version-4-and-version-6-later).

Use a current GnuPG. The reasons: the 2.4 branch has reached its end of life, and a certification-forgery bug gave full trust under the TOFU models. GnuPG fixed that bug in 2.5.22.

## Revocation

The primary key's revocation signature is made when the key is born. It is kept apart from the card, because after a loss it cannot be made. The primary key revokes a subkey. A revocation does not reach every verifier. See [revoke](revoke.md) and the [table of what each verifier does](openpgp-release-keys.md#revocation).

## Where ritueel fits

In the design, ritueel creates the primary key in its key store. In stage one, it adopts an existing key instead. It makes the revocation signature and binds the subkeys, including onto a card. It extends the expiry each year and writes the keyring file. The release pipeline builds the package from it. Only adopting a person's own key, and adding a subkey made elsewhere to it, is built (see [Not built yet](#not-built-yet)).

The guides cover daily use of the subkeys:

- [SSH login](../guides/openpgp-ssh-authentication.md)
- [Signing git commits and tags](../guides/openpgp-sign-git.md)
- [Signing releases](../guides/openpgp-sign-releases.md)
- [OpenPGP or Sigstore](../guides/openpgp-and-sigstore.md)

## Not built yet

- A new OpenPGP primary key.
- Making the subkeys, including onto a card. A subkey made elsewhere can be added to a person's adopted key.
- The yearly expiry extension.
- The keyring package and the full keyring file.

## Sources

- [Record 0009](../decisions/0009-release-keys-and-the-keyring.md) and the [keyring package reference](../reference/keyring-package.md): the keyring file and the package.
- GnuPG 2.4 refuses a version 6 certificate: measured 2026-11-01.
- GnuPG 2.4 end of life: 2026-06-30. Current stable: 2.5.24, read 2026-11-01.
- WKD: Internet-Draft, version 22, July 2026.

Checked against the repository: 2026-12-17.
