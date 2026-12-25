---
title: A YubiKey of firmware 5.8.0 went through the set-up of its Admin PIN, stopped runs and a key run with the sealed PIN (2026-12-25)
description: What ritueel's set-up of the OpenPGP Admin PIN did on one real card, also after a stop and with few tries left.
sidebar:
  order: 23
---

## Question

Does the set-up of the Admin PIN work on a real card, also when it is stopped before or after the card is changed? Does a key run then work with the sealed PIN? What does a correct Admin PIN do to the try counter?

## When

2026-12-25, from 15:46 to 15:53 UTC.

## Verdict

**On this card every set-up worked, two stopped set-ups were finished, and a key run took the Admin PIN from the sealed file. A correct Admin PIN set the counter back to three tries. Only a wrong PIN spent a try.**

## Method

One YubiKey of firmware 5.8.0, its OpenPGP application: a spare card in an external test board, with throwaway test keys. A script ran `ritueel` at a pseudo-terminal, typed the answers, and read the state of the card between the steps. Touch was off, and nobody was at the card. The program had the code of [pull request 94](https://github.com/opwerm/ritueel/pull/94).

## What the setup over- and under-counts

- **One card, one firmware.** Another firmware or another card may answer differently.
- **An external test board.** It is not a card in a port of a workstation.
- **A kill of the program.** The card kept its power, so this is not a loss of power.
- **Throwaway keys.** No key of a person was used.

## Numbers

| What was done | Result |
|---|---|
| Set-up of a card with factory PINs, Enter alone for the current PIN | The sealed file opened, and the card took its PIN. `check history` was clean. |
| Key run with a wrong passphrase of the sealed file | Refused with exit code 4. Nothing was written, and no try was spent. |
| Key run with the sealed PIN, a signing and an authentication key | Completed. `check history` and `status` were clean. |
| Set-up again with the generation 2, the card had the sealed PIN | Completed. The new PIN was taken, the old sealed file stayed, and both keys stayed as they were. |
| Set-up again with the generation 3 after a reset of the card | Completed. |
| Killed after the sealed file stood, before the card was changed | The card still took the factory PIN. After `close`, the next run finished the set-up with the same file. |
| Killed right after the card was changed | The card took the sealed PIN. After `close`, the next run saw that and finished. |
| Finishing with two tries of the Admin PIN left | Refused with `pin-tries-low`, and no PIN was sent. |
| A correct Admin PIN with two tries left | The counter was three again. |
| First set-up with a wrong current PIN typed | Refused with `wrong-pin`. Two tries were left, and nothing was written. The same plan then ran with the right answer. |

## Not measured

- A loss of power during the change of the PIN.
- The set-up of a root card (PUK and management key), which is not built.
- A card that a second bundle also uses.
- Another firmware, and another card.

## Roads not taken

- **A card with a PIN that a person uses.** A failed run could block it.

## Open questions

None.

## Changes made

On the spare card only: Admin PINs were set, and throwaway keys were made. After the run the OpenPGP application was reset, so the slots are empty and the PINs are the factory ones again.

What followed from it: [record 0003](../decisions/0003-root-cards.md) no longer lists the set-up as not proven, and the [cards page](../reference/cards.md) says what is measured.

## Raw logs

Not published. The values that matter are in the table above.
