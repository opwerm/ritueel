# What is a key file, and how is it opened?

*This page is read here, in the repository. It is not a page of the site [ritueel.id](https://ritueel.id/).*

A key file is a file that holds a private key, encrypted with age, a small file-encryption format. A holder with root cards opens it with a passkey on any one card, or with a recovery key kept apart. A holder without cards opens it with a passphrase alone. No root that others rely on lives in one.

Built today: `apply` adopts a person's own OpenPGP primary and keeps it in a key file that a passphrase opens. A test root keeps its keys as plain files in `test-only-keys`. The rest is not built yet: see [Not built yet](#not-built-yet). ritueel is early: its first version is an unsigned pre-release ([roadmap](../roadmap.md)); the picture shows the design.

This page assumes you know what a key pair is ([keys from zero](what-is-a-root.mdx#keys-from-zero)) and what a passkey is ([how passkeys work](how-passkeys-work.md)).

## What a key file is

In the design, ritueel generates a new key in memory and writes it into the file, never to a plain file on disk. A test root is the one exception. It has no passphrase, so its keys are plain files in a folder named `test-only-keys`. No real root shares a trust set with it. The encrypted file is the default home of a software key.

A key file is a copy by nature. It can be copied and read without a trace. It gives no evidence of where it lives. A backup is another copy, which is exactly the danger.

## What it is for

A key file is the home of drills, tests and development. It is also the home of a person's own OpenPGP primary, kept offline. No root that others rely on lives in a key file, and a software root never anchors a signed release. A key that can be copied is replaced after three years at the latest.

## How a key file is opened

Two kinds of key file exist. A key file for a holder with root cards has two ways in. The first is a passkey on each root card named for the file, and any one of those cards is enough. The second is a recovery key kept apart from the cards.

A key file for a holder without cards is opened by a passphrase alone. It holds only the passphrase recipient, because age v1 requires such a recipient to be the only one. So one file never has both a passkey and a passphrase.

[Where a root key lives](choosing-where-a-root-lives.mdx#a-key-in-a-file) says in short when to use which. The rest of this page follows the file for root cards, which is the default.

## A passkey that opens a key file

This is not built yet. It is the use that ritueel's design rests on. There is no site and no signature. A program, not a browser, talks to the card over USB. It asks the card for the secret of a passkey (see "A secret from a passkey" under [Passkeys in brief](how-passkeys-work.md#passkeys-in-brief)).

A file can be locked to several recipients, and each of them can open it alone. The key file has two: an **unlock key** and a recovery key. The private half of the unlock key is wrapped. A passkey on each card named as a way to open the file unwraps it. Any one of those cards is enough, and a file may name more than two. The secret is not used on the file itself. It unwraps a second key, the unlock key, so that locking a new file needs no card.

![Six panels. 1: the program reads the key file, which is locked to the unlock key and the recovery key. 2: the program asks the card for the secret of its passkey. 3: you type the PIN. 4: you touch the card, and it returns the secret. 5: the secret unwraps the unlock key, and the program opens the file. 6: the other way in is the recovery key, kept apart.](../figures/passkey-opens-key-file.svg)

A passkey on a root card opens a key file. There is no site and no signature. This is decided, not yet proven.

The passkey is of the [second kind](how-passkeys-work.md#passkeys-in-brief), so a key handle has to be given to the card. Where it is kept is not decided. The decision says the unlock key's private half is in memory at each unlock.

Writing a new key file needs no card, because the public half of the unlock key is a recipient. Browsers can do the same with the same standard, which they call PRF. ritueel does not unlock in its browser page, which runs on your own machine. The reason: the browser would hand the secret to the page's script.

Other programs use the extension this way. `systemd-cryptenroll` accepts FIDO2 tokens "that implement the ‘hmac-secret’ extension" to unlock a disk volume (systemd documentation). The age project's note describes a plug-in that reuses a passkey on a hardware token outside the browser. It also describes a stanza that holds the file key wrapped with a key derived from the PRF output. Check these facts again before you rely on one: see [Sources](#sources). ritueel's own way is the part still to be proven: PIN and touch over USB from a static binary.

**Decided, not yet proven.** Before this is built, a rehearsal card tries two points (milestone M1). They are a passkey secret with PIN and touch over USB from a static binary, and the offline system reaching the card's passkey side. If the proof fails, a key-agreement key in PIV slot 9d of each root card opens the file instead. Nothing else in the decision changes. The format of the wrapped key is not written yet.

**What the passkey does not remove.** A reset ends every passkey on the card, so the key file must also open another way. The design keeps a recovery key for this. If you lose the recovery key and every card named to open the file, the key files cannot be opened. Without its key handle a card cannot rebuild the passkey, so the key handle is as important as the card. Where it is kept is not decided.

## Not built yet

- A passkey on a root card that opens a key file, the M1 proof it waits for, and the PIV slot 9d fallback.
- The recovery key kept apart from the cards.

## Sources

- What this page says about ritueel is what [record 0002](../decisions/0002-where-a-key-lives.md) says. [0002](../decisions/0002-where-a-key-lives.md), rules 4, 9 and 11: what a key file is; [0002](../decisions/0002-where-a-key-lives.md), rules 7, 8, 11 and 15: what it is for; [0002](../decisions/0002-where-a-key-lives.md), rules 19, 20 and 21: opening it with cards; [0002](../decisions/0002-where-a-key-lives.md), rule 22: opening it without cards; [0002](../decisions/0002-where-a-key-lives.md), rule 23: the slot 9d fallback. [0005](../decisions/0005-a-ceremony-and-where-it-runs.md), rule 26 (the test root); [0007](../decisions/0007-changing-and-losing-a-root.md) (the M1 proof).
- The facts about passkeys were read on 2026-11-11 and not repeated since. Nothing was measured on a card.
- The age project, [Encrypting Files with Passkeys and age](https://words.filippo.io/passkey-encryption/) (published 2025-07-14), read 2026-11-11: a token that returns the credential's state in the credential id, and an age plug-in that reuses a passkey on a hardware token outside the browser.
- systemd, [systemd-cryptenroll](https://www.freedesktop.org/software/systemd/man/latest/systemd-cryptenroll.html), read 2026-11-11: FIDO2 tokens with the hmac-secret extension.

Checked against the repository: 2026-12-17.
