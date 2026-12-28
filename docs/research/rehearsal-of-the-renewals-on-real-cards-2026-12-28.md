---
title: The yearly renewals passed two rehearsals on YubiKeys of firmware 5.8.0, with test keys (2026-12-28)
description: The renewal of a person's keys, the visit of the standby's card, and two renewals of a company's root, run on real YubiKeys with test keys.
sidebar:
  order: 27
---

## Question

Do the yearly renewals run on real cards: of a person's published key and what is under it, of the standby key, and of a company's root? Does a company's birth take over a recovery pair in software that was made before? Do other programs accept what comes out?

## When

2026-12-28.

## Verdict

**Both rehearsals passed, with test keys, on one card model and firmware.** GnuPG and OpenSSL on another machine accepted what was checked. No real ceremony has been held.

## Method

The cards, the board and the script were those of [the rehearsals of the day before](rehearsals-on-real-cards-2026-12-27.md): YubiKeys with firmware 5.8.0, a Linux board (arm64) with no swap, a script that typed the answers and a person who touched the cards.

The years were played with a build of `ritueel` whose clock can be moved. The clock of the machine, of the cards and of GnuPG stayed real. The released program has no such switch.

**A person's years.** The published key `B` and the standby `C` were born 340 days ago, with daily keys on a day-to-day card. On the day itself the renewal was due. Its first run stopped at a touch that was left out on purpose, and was closed; the next run renewed the three subkeys and the certification of the standby. 370 days ahead, a new encryption key extended `B` and what was under it. 400 days ahead, the standby's card alone extended `C` to 36 months.

**A company's years.** A recovery pair in software was made with no bundle, and the birth of the company's root on two cards took it over. 340 days ahead the card of the year renewed the root certificate, the OpenPGP primary and the root list. 680 days ahead the card of the year was the other card, and it renewed them again. Files sealed to the recovery pairs were opened with each pair, and with `atoom-unseal` 0.34.0 from the released files.

## What the setup over- and under-counts

- **One card model and one firmware.** Another firmware or another card may answer differently.
- **A moved clock.** The cards did not grow older, and no real year passed.
- **A script at the terminal.** It typed the answers, so the pages a person reads were not judged.
- **Test keys.** No key of a person or a company was used.

## Numbers

| Rehearsal | Touches | Time | Result |
|---|---|---|---|
| A person's years | 34 | 484 s | Passed. GnuPG 2.4.8 on another machine: 14 checks, none failed. |
| A company's years | 39 | 287 s | Passed. OpenSSL 3.5.5 and GnuPG 2.4.8 on another machine: 23 checks, none failed. |

| What was tried | Result |
|---|---|
| A signature of the day card from before the renewal, after the old end | It verifies with the renewed certificate. |
| A touch left out in the renewal | The run stopped and named the signature. `close` settled it. |
| Two sealed files opened with a card, its PIN, its paper and a touch each | Opened, equal to the originals. Each file was written only after its touch. |
| The same with no touch | Refused. No output file was left. |

## Not measured

- A real ceremony, with keys that a person or a company uses.
- Another card model or firmware.
- A renewal of a company's root by the card whose turn it is not (`--with` and `--reason`).
- A renewal of a published key that has already ended, and of a former standby after a takeover.
- A loss of power during a run.

## Roads not taken

- **Moving the clock of the machine.** The logs and the other programs of the board would have seen the wrong time.

## Open questions

None.

## Changes made

On the cards of the rehearsals only: PINs were set, and test keys were made. The cards were reset at the end.

What followed from it: the pages and the changelog of 0.2.0 say that the renewals are proven with test keys.

## Raw logs

Not published. The values that matter are in the tables above.
