# What does an OpenPGP custody chain look like?

OpenPGP has no certificate authorities. A person or a project has one identity: a primary key and several subkeys. The primary key stays offline and only certifies. The subkeys do the daily work, best on a card. This page assumes the [basics](what-is-a-root.mdx#keys-from-zero) and [the custody chain](what-is-a-root.mdx#the-custody-chain).

## The chain

| Key | What it does | Lives in | Authority came from |
|---|---|---|---|
| Primary key | Certifies your name, binds the subkeys, extends and revokes them. | Offline, where only a ceremony reaches it. | Itself. People record its fingerprint. |
| Signing subkey | Signs commits, tags, releases and documents. | A card used every day. | A *binding*, a signature of the primary key. |
| Encryption subkey | Decrypts what people send you. | The same card, with an encrypted backup. | The same. |
| Authentication subkey | Logs you in, for example to SSH servers. | The same card. | The same. |

Each subkey does one job, so a break in one stays limited to that job. A lost card costs you its subkeys and not your identity. The primary key revokes them and binds new ones.

The signing and the authentication subkey are best born on the card. The encryption subkey is made in software and then loaded, so that a lost card does not lose your old mail.

## How a verifier learns your fingerprint

A signature proves which key made it. It does not say whose key it is. Four ways fill that gap, and you can combine them.

| Way | How it works | Its weak point |
|---|---|---|
| **A channel people already trust** | You publish the fingerprint on your website, over HTTPS, and in the release notes. | Whoever changes the page changes the fingerprint. |
| **A keyring package** | A package manager installs and updates your public keys. | It needs a package, and a first install from a trusted place. |
| **A key directory (WKD)** | A mail domain publishes the keys of its users at a standard address. | You trust the web server and the DNS of the domain. |
| **Web of trust** | People sign each other's keys after checking who they are. | Few people maintain it, and it does not deliver your key to a stranger. |

For software releases, ritueel recommends the keyring package together with a fingerprint on the project's website.

## Which version of OpenPGP

Publish **version 4** keys today. GnuPG 2.4 refuses to read a version 6 key, and the code hosts do not document support for it. Use a current GnuPG, because the 2.4 branch has reached its end of life.

## Revocation

The revocation signature of the primary key is made when the key is born, and kept apart from it. After a loss, nobody can make it. Not every program reads a revocation. See [revoke](revoke.md).

## Where ritueel fits

ritueel is for the primary key, not for the daily work. Today it adopts a person's existing primary key into an encrypted file and makes its revocation signatures. It can also bind a subkey that was made elsewhere or on a card.

ritueel also makes two new primary keys for a person, one born on each of two root cards. One is published, the other stands by. This is proven with test keys only. The subkeys live on [day-to-day cards](../how-it-works/index.mdx#day-to-day-card). For a project, ritueel is to write the keyring file, and the project's pipeline builds the package from it.

If your subkeys are already on a card, these guides work today:

- [Sign git commits and tags](../guides/openpgp-sign-git.md)
- [Sign a release](../guides/openpgp-sign-releases.md)
- [Log in with SSH](../guides/openpgp-ssh-authentication.md)

[OpenPGP or Sigstore](../guides/openpgp-and-sigstore.md) compares two ways to sign a release.

## Not built yet

- A person's primary key in the cloud.
- The keyring package.

These come with the next version: a company's primary key in AWS KMS, never run against AWS, and a keyring file for a software key with its yearly renewal. The renewal below an adopted key comes with it too. It is tested with simulated cards only.

## Sources

- The keyring file and the package: [record 0009](../decisions/0009-release-keys-and-the-keyring.md). A person's own key: [record 0008](../decisions/0008-a-persons-own-key.md).
- GnuPG 2.4 refuses a version 6 key: measured 2026-11-01. End of life of GnuPG 2.4: 2026-06-30, read 2026-11-01.
- WKD is an Internet-Draft (version 22, July 2026), not yet a standard.
- What is built: [built so far](../reference/cli.md#built-so-far).

Checked against the repository: 2026-12-25.
