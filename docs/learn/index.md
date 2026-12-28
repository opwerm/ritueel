# Learn

*This page is read here, in the repository. It is not a page of the site [ritueel.id](https://ritueel.id/).*

ritueel teaches first. These pages explain how to keep a root key safe, whatever tool you use; of ritueel, only [a part is built](../reference/cli.md#built-so-far). Only the first group, Basics, starts from zero. Every other page says in its first lines what it assumes, and links to the basics. If you come with a goal, the [table of goals](#goals) says which pages to read.

> **The name.** *ritueel* is Dutch for "ritual" (plural *rituelen*). Pronounced /ri.tyˈʋeːl/ (ri‧tu‧eel), roughly "ree-tü-VAYL", stress on the last syllable. [Hear it](https://commons.wikimedia.org/wiki/File:Nl-ritueel.ogg) · [Wiktionary](https://en.wiktionary.org/wiki/ritueel)

## Basics

- [What is a root?](what-is-a-root.mdx) The key everything else hangs from, and what goes wrong when it is lost or stolen. Five ideas about keys that the other pages use.

## Down the chain

- [What is a custody chain?](custody-chain.md) Who or what holds each key from the root to the leaf, and four chains side by side.
- [What is a private PKI?](chain-private-pki.md) Your own root, an intermediate for each environment, and how the root reaches every client.
- [What does an OpenPGP custody chain look like?](chain-openpgp.md) The primary key, its subkeys, and how a verifier learns your fingerprint.
- [How does SSH decide which key may log in?](chain-ssh.md) Raw keys, an SSH certificate authority, and the list of CA keys that hosts trust.

## Where a key lives

- [How does a YubiKey hold keys?](how-a-yubikey-holds-keys.md) What is inside a YubiKey 5, how PIV, OpenPGP and FIDO2 differ, and what locks or wipes a card. Under it, the page [How do passkeys work?](how-passkeys-work.md) covers what a passkey is, how a sign-in goes, and what the PIN and the touch protect.
- [How does a KMS key work?](how-a-kms-key-works.md) What an AWS KMS signing key is made of, what limits it, and how it compares with a card slot.
- [What is a key file, and how is it opened?](a-key-in-a-file.md) What a key file is for, and how a passkey on a root card opens it.
- [Where should a root key live?](choosing-where-a-root-lives.mdx) Two questions that pick a key file, a pair of root cards or a cloud key. What each costs a year.

## Side by side

- [Why does one root have several keys?](two-roots.md) How the cards alternate, and how a key is added, moved, retired and revoked.
- [What happens to a root over its life?](life-of-a-root.md) Create, sign, record, back up, re-sign, rotate, revoke, recover, in order.
- [What does revoking a key do?](revoke.md) Lost or exposed a key? Make the certificate before you need it, and know what it reaches.

## Goals

Each row starts from what you want to do, and names the chain, the keys, what ritueel does and the pages to read in order. The guides are in the repository; a tool a guide uses is planned unless the guide says it is built.

| Goal | Chain | Keys | What ritueel does | Read |
|---|---|---|---|---|
| Keep the root of a private PKI for your services | [Private PKI](chain-private-pki.md) | An X.509 root key on two root cards or in a cloud key with a replica. An intermediate for each environment, held by the system that issues certificates. | Holds the root, signs each intermediate at a ceremony, builds the CA bundle, the root list and the CRL. It issues no leaf certificates ([record 0001](../decisions/0001-what-ritueel-is.md), rule 9; [record 0006](../decisions/0006-bundle-history-and-trust-files.md), rules 13, 16, 23 and 24). | [Private PKI](chain-private-pki.md), then [KMS](how-a-kms-key-works.md) or [YubiKey](how-a-yubikey-holds-keys.md), then [Choosing](choosing-where-a-root-lives.mdx). Guide: [Prepare the cloud root](../guides/prepare-the-cloud-root.md). |
| Sign a release with OpenPGP | [OpenPGP](chain-openpgp.md) | The primaries of the root, one for each root key, certify only, on a root card or in the cloud. A release subkey that the root binds. | Makes the keyring file. The project's pipeline packages and publishes it ([record 0009](../decisions/0009-release-keys-and-the-keyring.md), rules 1, 21 and 22). | [OpenPGP](chain-openpgp.md), [Revoke](revoke.md), then [OpenPGP release keys and the keyring](openpgp-release-keys.md). Guide: [Sign software and releases](../guides/openpgp-sign-releases.md). |
| Your own OpenPGP key, to sign commits and documents and to decrypt what people send you | [OpenPGP](chain-openpgp.md) | A primary that only certifies, kept offline in an encrypted file. A signing subkey and an authentication subkey made on each day-to-day card. An encryption subkey made in software and loaded onto the card. | Adopts the primary or makes it, makes its revocation signature, binds the subkeys and renews them each year. Using the keys belongs to other tools ([record 0008](../decisions/0008-a-persons-own-key.md), rules 5, 7, 9 and 10; [record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 21; [record 0001](../decisions/0001-what-ritueel-is.md), rule 13). | [OpenPGP](chain-openpgp.md), [A key in a file](a-key-in-a-file.md), [Revoke](revoke.md). Guide: [Your own OpenPGP key](../guides/personal-openpgp.md). |
| SSH login with certificates | [SSH](chain-ssh.md) | A break-glass SSH CA key, held like a root key. The CA keys of a system stay with that system. | Holds the break-glass SSH CA key offline and builds the signed SSH CA key list for hosts ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rules 25 to 29). | [SSH](chain-ssh.md), then [Choosing](choosing-where-a-root-lives.mdx). Guide: [After a ceremony](../guides/after-a-ceremony.md#sshd). |

A decision record is a file in `docs/decisions/` in the repository. [The design](../design.md) says what the records decide. Pages cite the records for the reason behind a rule. Words with one fixed sense are in the [glossary](../glossary.md).

:::note[Design phase]
ritueel's newest version, 0.2.0, is an unsigned pre-release. Where a page says what a tool does, the tool is planned unless the page says it is built; the [roadmap](../roadmap.md) has the order.
:::
