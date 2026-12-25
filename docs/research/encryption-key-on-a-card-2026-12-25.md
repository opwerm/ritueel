---
title: ritueel made an encryption key, loaded it onto a YubiKey of firmware 5.8.0, and GnuPG 2.4.8 decrypted through the card (2026-12-25)
description: What the make, the load and the use of an encryption key did on one real card, and an old backup that GnuPG 2.4.8 did not open at first.
sidebar:
  order: 25
---

## Question

Does `ritueel apply` make an encryption key and load it onto a real card, also after a stop and after a replacement? Does GnuPG then decrypt through the card, and does an old message still open from the old backup?

## When

2026-12-25, from 18:09 to 18:18 UTC.

## Verdict

**On this card the make and the load worked, a replacement and a killed load too, and GnuPG decrypted through the card. 9 of the 10 scenarios passed at once.** The tenth failed at its last step: GnuPG 2.4.8 answered `Bad secret key` to the old backup. Measured afterwards: GnuPG 2.4.8 sometimes rejects a key that was imported with `--batch`, one that GnuPG made too. The same backup opened with an import without `--batch`. Why GnuPG does this was not found.

## Method

One YubiKey 5 NFC with firmware 5.8.0, its OpenPGP application: a spare card in an external test board (arm64), with throwaway test keys. `ritueel` was built from commit `64789efa`, the head of [pull request 104](https://github.com/opwerm/ritueel/pull/104), merged unchanged. GnuPG was 2.4.8 with libgcrypt 1.12.0, from Ubuntu. `scdaemon` used its own CCID driver, in a mount namespace that shows one USB device. A script ran `ritueel` at a pseudo-terminal, typed the answers and read the state of the card between the steps. Nobody was at the card.

The scenarios: a set-up with an adopted test key and two subkeys; the make; a load with a wrong passphrase; the load; `apply` again; decryption by GnuPG; a new key over the old one; a load killed after the key was sent; a foreign key in the slot; and a last reset.

## What the setup over- and under-counts

- **One card, one firmware.** Another firmware or another card may answer differently.
- **An external test board.** It is not a card in a port of a workstation.
- **No person at the card.** The successful decryptions were made with touch off, set by a test tool.
- **A kill of the program.** The card kept its power, so this is not a loss of power.
- **Throwaway keys.** No key of a person was used.

## Numbers

| What was done | Result |
|---|---|
| The make of the key (X25519) | No card was used, and the card did not change. The backup was read back and opened. |
| Load with a wrong passphrase of the backup | Asked three times, then refused with `wrong-passphrase`, exit code 4. No try of a PIN was spent. |
| The load | The card showed the key, with touch `on`. The signing and authentication keys stayed. |
| `apply` again | `nothing to apply`. |
| Decryption by GnuPG with touch `on`, no touch | Ended after 15 s with `Timeout`. |
| Decryption by GnuPG with touch `off` | The message opened. No try was spent. |
| A second key loaded over the first, touch `off` before the load | The old backup had to open first. After the load the card showed the new key only, with touch `on`. |
| The new message through the card | It opened (touch `off`). |
| The first message through the card after the replacement | It did not open. In batch mode GnuPG asked for the card again and again, until it was stopped after 90 s. |
| The first message from the old backup, by hand | `Bad secret key`. |
| A load killed right after the key was sent | `status` reported it. After `close`, the next `apply` saw that the card held the key, did not send it again, and finished. |
| A foreign key in the slot | Refused with `slot-occupied`, exit code 3. The slot did not change, and no try was spent. |
| The end | The OpenPGP application was reset: empty slots and factory PINs. |

## The backup that did not open

Measured afterwards on a workstation with the same GnuPG 2.4.8, with throwaway keys and no card:

| What was done | Result |
|---|---|
| Import with `gpg --batch --import`, then a decryption | Erratic. One sequence of commands failed with `Bad secret key` 12 times of 12, another worked 72 times of 72. After some failures the second try worked, after others it did not. |
| The same with a key that GnuPG made itself | It failed in one sequence and worked in others. |
| Import without `--batch`, then a decryption | It worked 72 times of 72, 48 of them with a backup of ritueel. |
| Both imports with GnuPG 2.4.9 (libgcrypt 1.12.4) | No failure. |
| Steps 2 to 4 of [Open a backup by hand](../guides/personal-openpgp.md#open-a-backup-by-hand), word for word | The message opened. |

After an import with `--batch` the key is kept in a form that GnuPG calls `openpgp-native`, until its first use; without `--batch` it is not. The cause of the failure is not known, and the release notes of GnuPG 2.4.9 name nothing that fits. The rehearsal script used `--batch` when it failed; the guide does not. The hand step was not repeated on the board.

## Not measured

- A decryption with a real touch.
- A mail program.
- Two cards.
- What in GnuPG 2.4.8 makes it reject the key.
- A loss of power during the load.

## Roads not taken

- **A card with a key that a person uses.** The run destroys the keys of the OpenPGP application.

## Open questions

None.

## Changes made

On the spare card only: PINs were set, throwaway keys were made and loaded, and touch settings were written. The run ended with a reset of the OpenPGP application, so the slots are empty and the PINs are the factory ones.

What followed from it: the [guide](../guides/personal-openpgp.md#open-a-backup-by-hand) says what to do about `Bad secret key`, and [record 0008](../decisions/0008-a-persons-own-key.md), the [cards page](../reference/cards.md) and [Personal OpenPGP](../reference/personal-openpgp.md) say what is measured.

## Raw logs

Not published. The values that matter are in the tables above.
