---
title: Two rehearsals of the ceremonies with main keys on cards passed on YubiKeys of firmware 5.8.0, with test keys (2026-12-27)
description: A person's life with main keys on two cards and a company's root on two cards, run on real YubiKeys with test keys, and what stays unproven.
sidebar:
  order: 26
---

## Question

Do the ceremonies of main keys on root cards run on real cards, from the adoption of the cards to a revocation and a takeover? Does the birth of a company's root on two cards run on them? Do other programs accept what comes out?

## When

2026-12-27.

## Verdict

**Both rehearsals passed, with test keys, on one card model and firmware.** OpenSSL and GnuPG on another machine accepted what was checked. No real ceremony has been held.

## Method

YubiKeys with firmware 5.8.0, with test keys only, in an offline-style Linux board (arm64) with no swap. A script ran `ritueel`, and a person touched the cards. Every command that opens a secret ran with the memory protection of [record 0017](../decisions/0017-a-command-that-opens-a-secret-protects-its-memory.md).

**A person's life.** Two root cards were adopted. The published key `B` and the standby `C` were born on them. `B` was revoked as compromised, as if its card was lost, and `C` took over. A new standby `D` was born, with a missed touch and a killed program in between. The daily signing and authentication keys and the encryption key went onto a day-to-day card, which made one signature and one decryption. The day-to-day card was revoked as lost. The same three cards were root cards and day-to-day card in turn.

**A company's root.** Both cards were adopted by a personal bundle, and two requests for card secrets were answered. A birth was killed after the keys of the first card. The next birth deleted them and made the X.509 root, the OpenPGP primary and the backup recovery key on both cards, and the recovery pair in software, with the papers.

## What the setup over- and under-counts

- **One card model and one firmware.** Another firmware or another card may answer differently.
- **An offline-style board,** not the offline system of [record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md) on a workstation.
- **No swap on the board.** The stop when swap appears during a run was not reached.
- **A script at the terminal.** It typed the answers, so the pages a person reads were not judged.
- **A kill of the program.** The card kept its power, so this is not a loss of power.
- **Test keys.** No key of a person or a company was used.

## Numbers

| Rehearsal | Touches | Time | Result |
|---|---|---|---|
| A person's life | 36 | 464 s | Passed. GnuPG 2.4.9 on another machine accepted the certificates and revocations: 54 checks, none failed. |
| A company's root | 40 | 339 s | Passed. OpenSSL and GnuPG on another machine accepted the root certificates, the keyring and the revocations. |

| What was tried in the company's rehearsal | Result |
|---|---|
| Each recovery pair on a card, with its paper, its card and a touch | It opened. |
| The recovery pair in software, with its passphrase | It opened. |
| A wrong paper | Refused. |
| A wrong passphrase | Refused. |

In the first of the runs, the script of the rehearsal, not `ritueel`, failed to reset one card at the end, and a separate clean-up reset it. An earlier attempt stopped at a missed touch before any key was made.

## Not measured

- A real ceremony, with keys that a person or a company uses.
- Another card model or firmware.
- The stop when swap appears during a run.
- A loss of power during a run.
- The yearly renewal, the retirement of an adopted key and the replacement of a company's lost root card, which were not built then. The renewal passed [a rehearsal on the next day](rehearsal-of-the-renewals-on-real-cards-2026-12-28.md).

## Roads not taken

- **Cards with keys in use.** A rehearsal destroys the keys on its cards.

## Open questions

None.

## Changes made

On the cards of the rehearsals only: PINs were set, and test keys were made, loaded and revoked. The cards were reset at the end.

What followed from it: the ceremonies with main keys on cards are on in every build, and [record 0008](../decisions/0008-a-persons-own-key.md), [record 0015](../decisions/0015-a-backup-recovery-key-is-a-pair.md) and [record 0017](../decisions/0017-a-command-that-opens-a-secret-protects-its-memory.md) say what is proven.

## Raw logs

Not published. The values that matter are in the tables above.
