# The design in brief

This page says what is decided. Only [a part of it is built](reference/cli.md#built-so-far). Each part names the records that decide it. [How it works](how-it-works/index.mdx) has the pictures.

## What ritueel is

- A command-line program for the roots of a company or of one person. A [root](glossary.md) is an X.509 trust anchor, an OpenPGP identity or an SSH CA.
- A teaching product first. The person decides; the program plans, checks and records.
- It will not sign online, issue leaf certificates, store secrets or manage staff keys. Systems that do such work send requests through the [hand-off contract](reference/hand-off-contract.md).

Records [0001](decisions/0001-what-ritueel-is.md) and [0002](decisions/0002-where-a-key-lives.md).

## Where a root lives

- A key is born in its key store and never leaves it. The key stores are a key file, a pair of root cards and a cloud key service. Only a person's own key may be imported.
- A root that others rely on lives on cards or in the cloud, because a file can be copied without a trace. The backup is a second card with its own key, or a replica in the cloud.
- The accepted limit: whoever holds a root card and its PIN, or the cloud role, can sign. That ends when the key is revoked and the news reaches those who trust it.
- The key that opens your backups on a bad day is a pair, one half on a root card and one half on paper. The birth of a company's root makes it, proven with test keys only. Not built yet: the backup of a bundle, one closed file that its storage cannot open.

Records [0002](decisions/0002-where-a-key-lives.md), [0004](decisions/0004-the-cloud-root.md), [0012](decisions/0012-key-stores-come-from-atoom.md), [0015](decisions/0015-a-backup-recovery-key-is-a-pair.md) and [0016](decisions/0016-a-closed-backup-of-a-bundle.md).

## Cards

- The two root cards protect against loss. They are not a rule that two people must agree.
- A root key on a card always needs the PIN and a touch.
- One pair will serve up to four bundles.

Record [0003](decisions/0003-root-cards.md).

## A ceremony

- One command, `apply`, runs the ceremonies; `revoke` is a command of its own. A person writes what is wanted; ritueel finds what is not applied yet and plans it.
- The plan fixes every byte to sign, except new keys. The person confirms it by typing the first eight characters of its digest, a short fingerprint of the plan.
- The ceremony record comes last and names the record before it. So the history shows what was signed.

Records [0005](decisions/0005-a-ceremony-and-where-it-runs.md) and [0006](decisions/0006-bundle-history-and-trust-files.md).

## Where a root is used

- A key that can be copied is used only in the offline system: a computer started from a USB stick, with no network. A test root is the exception.
- A root on cards may be used on your workstation, under [four conditions](decisions/0005-a-ceremony-and-where-it-runs.md). A cloud root always is, because it needs the network.

Record [0005](decisions/0005-a-ceremony-and-where-it-runs.md).

## After a ceremony

- ritueel changes only your bundle. For everything else it prints what to do next.
- The one thing it may send out is your public OpenPGP key. A separate command sends it to two known keyservers, or to your own list, after a typed confirmation. It comes with the next version.

Records [0011](decisions/0011-publishing-and-what-to-do-after-a-ceremony.md) and [0014](decisions/0014-ritueel-knows-two-keyservers.md).

## The app and the command line

- ritueel has two complete ways, the app and the command line. One engine does the work of both. The app comes with the next version.
- The app is a window on your own computer. It opens no port, ends with its window and keeps no PIN.
- The [demo](/demo/) on this site shows made-up data.

Records [0010](decisions/0010-the-engine-the-process-and-the-page.md) and [0018](decisions/0018-ritueel-is-used-wholly-in-its-app-or-on-the-command-line.md).

## A person's key

- A person has two primary keys, one born on each of two root cards. One is published, the other stands by. An existing key can be adopted first and vouch for both.
- Each day-to-day card gets its own signing and authentication subkeys.

Record [0008](decisions/0008-a-persons-own-key.md).

## Changing a root, and releases

- A root changes by adding, overlapping, retiring and revoking its keys. A theft is answered by revoking the key, never by a second copy.
- A release will be proved by a signed checksum file, with a second signature from the release workflow beside it.

Records [0007](decisions/0007-changing-and-losing-a-root.md) and [0009](decisions/0009-release-keys-and-the-keyring.md).

## Not proven or not decided

The last section of each record lists what waits for a proof or a decision. The open decisions are [issues with their own label](https://github.com/opwerm/ritueel/labels/status%3Aneeds-decision).

## Sources

- The accepted decision records in `docs/decisions/`.
- What is built: [Built so far](reference/cli.md#built-so-far).

Checked against the repository: 2026-12-25.
