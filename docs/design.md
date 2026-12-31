# The design in brief

This page says what is decided. Only [a part of it is built](reference/cli.md#built-so-far). Each part names the records that decide it. [How it works](how-it-works/index.mdx) has the pictures.

## What ritueel is

- A command-line program for the roots of a company or of one person. A [root](glossary.md) is an X.509 trust anchor, an OpenPGP identity or an SSH CA.
- A teaching product first. The person decides; the program plans, checks and records.
- It will not sign online, issue leaf certificates, store secrets or manage staff keys. Systems that do such work send requests through the [hand-off contract](reference/hand-off-contract.md).
- For a program that does not speak the contract, ritueel will also sign a plain request for an intermediate, within limits that the person sets. Built, tried on simulated cards only<span data-until="next-release">; not in 0.2.0</span>.

Records [0001](decisions/0001-what-ritueel-is.md), [0002](decisions/0002-where-a-key-lives.md) and [0024](decisions/0024-ritueel-also-signs-a-plain-request.md).

## Where a root lives

- A key is born in its key store and never leaves it. The key stores are a pair of root cards, a cloud key service and a locked file. Only a person's own key may be imported.
- A root lives in one of the three, not in two kinds at once. That holds for a person and for a company. A person may replace it by a new key in another place.
- A locked file has a risk: it can be copied without a trace. So it will have backups in two places, and it is replaced within three years. Built today for a file: a test root, and a person's own key that they bring along.
- The backup of a root on cards is a second card with its own key. In the cloud it is a replica.
- The accepted limit: whoever holds a root card and its PIN, or the cloud role, can sign. That ends when the key is revoked and the news reaches those who trust it.
- The key that opens your backups on a bad day is a pair, one half on a root card and one half on paper. The birth of a company's root makes it, proven with test keys only. Not built yet: the backup of a bundle, one closed file that its storage cannot open.

Records [0002](decisions/0002-where-a-key-lives.md), [0004](decisions/0004-the-cloud-root.md), [0012](decisions/0012-key-stores-come-from-atoom.md), [0015](decisions/0015-a-backup-recovery-key-is-a-pair.md), [0016](decisions/0016-a-closed-backup-of-a-bundle.md) and [0019](decisions/0019-a-gpg-key-and-a-certificate-root-are-two-ways.md).

## Cards

- The two root cards protect against loss. They are not a rule that two people must agree.
- A root key on a card always needs the PIN and a touch.
- One pair will serve up to four bundles.

Record [0003](decisions/0003-root-cards.md).

## A ceremony

- One command, `apply`, runs the ceremonies; `revoke` is a command of its own. A person writes what is wanted; ritueel finds what is not applied yet and plans it.
- The plan fixes every byte to sign, except new keys. On the command line the person confirms it by typing the first eight characters of its digest, a short fingerprint of the plan. In the app the person types a name: the root, the person or the project.
- The ceremony record comes last and names the record before it. So the history shows what was signed.

Records [0005](decisions/0005-a-ceremony-and-where-it-runs.md), [0006](decisions/0006-bundle-history-and-trust-files.md) and [0018](decisions/0018-ritueel-is-used-wholly-in-its-app-or-on-the-command-line.md).

## Where a root is used

- A root on cards may be used on your workstation, your normal computer, under [four conditions](decisions/0005-a-ceremony-and-where-it-runs.md). A cloud root always is, because it needs the network.
- A locked file may be opened there too, in a ceremony only. ritueel says once that a bad program on that computer could copy the file, and the person accepts that. Not built yet for a real root.
- The offline system, a computer started from a USB stick with no network, stays possible for cards and files. It is not built yet.

Records [0005](decisions/0005-a-ceremony-and-where-it-runs.md) and [0019](decisions/0019-a-gpg-key-and-a-certificate-root-are-two-ways.md).

## After a ceremony

- ritueel changes only your bundle. For everything else it prints what to do next.
- The one thing it may send out is your public GPG key, to two known key servers or to your own list. It first shows what each server has. The command `ritueel keys publish` does this, tried against a local test server only<span data-until="next-release">; 0.2.0 sends nothing</span>. The app cannot publish yet.
- One yes covers the send. It names every server and what is sent, and says that it cannot be taken back. The person can take a server away before the yes.

Records [0011](decisions/0011-publishing-and-what-to-do-after-a-ceremony.md), [0014](decisions/0014-ritueel-knows-two-keyservers.md) and [0021](decisions/0021-ritueel-shows-where-a-public-key-is.md).

## The process and the page

- ritueel has two ways: an app and the command line. Each is meant to lead a goal from the first question to the last step. Both are partly built, tried on simulated cards only<span data-until="next-release">; 0.2.0 has no app</span>.
- The app opens in a window of its own, with a browser that ritueel starts and that reaches no network. It ends when the window closes. Nothing runs in the background.
- A PIN is typed only on a page of its own, without outside code. No PIN is kept after the step that asked for it.
- [Try it](/try/) on this site is the same app with made-up cards. Nothing is sent, and no real PIN belongs there.

Records [0010](decisions/0010-the-engine-the-process-and-the-page.md), [0018](decisions/0018-ritueel-is-used-wholly-in-its-app-or-on-the-command-line.md) and [0025](decisions/0025-the-screens-use-libraries-the-question-page-uses-none.md).

## A person's key

- A person has two main GPG keys, one born on each of two root cards. One is published, the other stands by. An existing key can be adopted first and vouch for both.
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

Checked against the repository: 2026-12-30.
