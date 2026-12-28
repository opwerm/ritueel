---
title: The command line
description: What the ritueel command line will do at a ceremony, the one act it runs, the checks it makes before each touch, and how it handles PINs, touches and expiry.
sidebar:
  order: 1
---

*Most commands are not built yet. The built ones are listed under [Built so far](/reference/cli/#built-so-far). `apply` runs three ceremonies: a test root's first, the adoption of a person's OpenPGP key, and adding a subkey to it. That subkey is made elsewhere, or a day-to-day card makes it in the ceremony; only that ceremony talks to a card. This page describes what the commands will do ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md)); the commands and their exit codes are in [the command reference](/reference/cli/). To learn what a ceremony is before you meet the tool, read [What a ceremony is](/learn/ceremonies/).*

The command line is the first of three faces of the ceremony engine; the others are the guided mode and the read-only local page ([the wizard](/tools/wizard/)). A ceremony is a scripted, reviewable use of a root key. A key that can be copied, a key file, is used only in a machine booted from a read-only system made for the purpose (the offline system), never in the everyday system (ritueel teaches this and does not check it). A key that cannot be copied, a root on cards or a cloud root, may be used on your workstation. A cloud root always runs there, because the offline system has no network; the offline system is an option for a root on cards. A root on cards needs four conditions: a touch for every signature, the number of signatures stated in the plan, no retry of a failed touch, and the result checked on a second device. A cloud key has no touch: for a cloud root the typed digest and the role session stand, its audit trail records every signature, and the other three conditions apply ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md), rules 23 and 24). The program checks nothing about the machine, so the check on a second device is taught, not checked. A test root may be used on the workstation or on a rehearsal card. The machine is not trusted: the root keys never leave their key store, so a compromised machine cannot copy a key it never holds. It can still try to trick the holder, which is why the checks below exist.

## One act

Every ceremony is one `apply`. Its plan fixes every byte that will be signed, and can be written on one machine and reviewed on another before a card is touched. A person confirms by typing the first eight characters of the plan's digest. An attempt is written before the first key is born, ritueel checks each result with code that did not sign it, and the ceremony record is written last.

## What the tool checks

1. **The card.** Read its serial, and check it against the cards registered in the bundle before anything is written: the right card for the root, PIN tries left, no default PIN, PUK or management key ([the checks](/reference/cards/#what-is-checked-on-a-card)). The holder sets the PIN with the maker's tool ([Prepare a root card](/guides/prepare-a-root-card/)); ritueel's adoption of the card replaces the PUK and the management key. Built for a day-to-day card: one card plugged in is used. With several, ritueel opens none, lists the USB ports and asks for `--card-port PORT` ([record 0008](../decisions/0008-a-persons-own-key.md), rule 18).
2. **The attestation of every key it certifies, and of every root key it creates.** A card's chain must lead to the maker's current root through the maker's intermediates, which ritueel ships and refreshes; a KMS key is read from the service, with its policy and replica ([the checks](/reference/kms-root/#the-checks)). A key that cannot be attested is refused where policy asks for it, and always for a hardware or cloud root key; an imported key cannot be attested.
3. **What is about to be signed.** Show the key's fingerprint, its key store, its lifetime and the serial before each touch. The holder confirms by comparing, not by pressing a button.
4. **The result.** After signing, verify the certificate or binding against the request and the plan.
5. **The record.** Write a hash-chained ceremony record that contains no PIN, no key and no secret.

A PIN is entered by the holder at the terminal. The tool never retries a wrong PIN ([record 0002](../decisions/0002-where-a-key-lives.md), rule 3) and refuses to run when too few tries are left ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md), rule 19). A root card needs three. A day-to-day card needs two for each PIN, so that one mistyped PIN does not stop the next run. A rehearsal card counts as the kind it rehearses. A card blocks after three wrong PINs. The PINs the holder types live in the holder's password manager, one entry per card; the PUK and the management key are random and sealed in the bundle ([record 0003](../decisions/0003-root-cards.md), rule 15).

## Three kinds of work

| Work | When | Card | Result |
|---|---|---|---|
| Renewals, yearly: `ritueel apply` | From 4 months before the end; built for a person's main key and a company's root on root cards | The card for the year | New 13-month certificates over the same intermediate keys, and new bindings that extend the same subkeys. The card's own root key extended, a new keyring file and root list. |
| Intermediate add or replace: `ritueel apply`. Intermediate revoke: `ritueel revoke` | Between yearly ceremonies | The card for the year; for `revoke`, the card of each root key that issued an unexpired certificate of the intermediate | Add: a certificate, binding or SSH CA key listing for a new intermediate. Replace: new key material, on an event. Revoke: the certificate and binding withdrawn, and the certificate put on the issuing root key's [CRL](/reference/crl/). |
| Root key add or retire: `ritueel apply`. Root key revoke: `ritueel revoke` | A card is lost, retired or compromised | Every active card; for a revoked one, its stored removal authorisation | A new root key that an active root key vouches for, an overlap that ends on a day you name, or a root list without the old root key ([root transitions](/reference/transitions/)). |

Each is one or two commands. [Adopting the roots](/guides/root-adoption/) is the first one you run, and [A lost root card](/guides/lost-root-card/) walks through the last. An intermediate key is renewed by re-signing ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 17) and replaced on an event, and a key in software also at most every three years ([record 0002](../decisions/0002-where-a-key-lives.md), rules 15 and 16).

## After a ceremony

ritueel prints what to do: a list of next steps (what changed, who needs it, how). For an OpenPGP key the last, optional step is publishing it with a separate command, which asks for a typed confirmation and sends only to two known keyservers, or to your own list instead ([record 0014](../decisions/0014-ritueel-knows-two-keyservers.md)). For a code host, a web site, your software or the trust store of a machine ritueel prints files, links and commands, and runs none of them. See [After a ceremony](/guides/after-a-ceremony/) and [record 0011](../decisions/0011-publishing-and-what-to-do-after-a-ceremony.md). The names are proposed.

## A missed touch

A touch not given comes back from the card after about 15 seconds. On a card of firmware 5.8.0, a decipher and a signature of the OpenPGP application ended after 14.5 seconds with the status 6600 ([measured 2026-12-25](../research/yubikey-openpgp-touch-and-x25519-load-2026-12-25.md)). A missed touch on an authentication is not measured yet. A [note of 2026-10-31](../research/card-libraries-and-tooling-2026-11-01.md) records a generic security status; it names neither the status word nor the application.

For a subkey on an OpenPGP card with touch `on` or `cached` that is refused just after the card took the PIN, the tool says what the status proves:

- **6600**, the word of the card specification for a touch that was not given: "no touch was given in time (status 6600)".
- **6982**, "security status not satisfied": "no touch was given in time, or the card no longer held the PIN as verified (status 6982)".

It does not time the answer and does not retry.

For a root card, [record 0003](../decisions/0003-root-cards.md), rule 20, holds instead: a refusal after 10 seconds or more is reported as "no touch was given in time, or the PIN state was lost", and a sooner one as a refusal. In both cases the tool claims no more than it knows.

## Root validity and its extension

A root key is valid for about three years, and each use extends it. The card that signs at a ceremony also extends its own root key to about three years from that day:

- **OpenPGP.** A new self-signature on the primary moves its expiry.
- **X.509.** The root certificate is re-issued over the same key and the same subject, with a new validity.
- **Pinning holds.** Clients of the signed root list pin the root keys, not their certificates, so a re-issued certificate keeps the pin.
- **A dead or lost card shows itself.** Its root key is not extended, and runs out.

`status` warns about a root key 6 months, 3 months and 30 days before it expires. Cards alternate, so a healthy root key always has about a year left; a warning means an extension was missed, with time left to act.

## One process behind the commands

Every command that reads or writes a bundle talks to one ritueel process. The first command that needs it starts it; it is not installed as a system service, is never started at login or boot. The command line and the local page reach it on one fixed port of the loopback address (7488), with a token read from a file that only you can read. It ends by itself after 15 minutes without a call, at once on a stop command, and at logout or reboot. It keeps no PIN, no passphrase and no secret between calls, and holds no card between calls. When you confirm a ceremony, the digest you type in the terminal goes to it with that token. ([record 0010](../decisions/0010-the-engine-the-process-and-the-page.md), [the details](/reference/wizard/#the-ritueel-process).)

## Which code talks to the cards

The CLI is written in Go. The root keys of a card live in PIV slots, reached through atoom's PIV driver ([record 0012](../decisions/0012-key-stores-come-from-atoom.md)), and ritueel builds the OpenPGP packets itself: one applet, one library, one binary, and no `gpg` at run time. A root card is never also a server, day-to-day or rehearsal card, because the program that holds a card keeps every other out. The reasons, and the roads not taken, are in [record 0003](../decisions/0003-root-cards.md), and the spike behind them in [Card libraries and tooling](/research/card-libraries-and-tooling-2026-11-01/).
