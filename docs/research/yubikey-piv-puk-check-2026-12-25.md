---
title: A YubiKey of firmware 5.8.0 says yes to its own PUK without changing it, and a right PUK gives the tries back (2026-12-25)
description: How a program can find out whether a PUK is the one of the card, and what a right and a wrong PUK do to the try counter.
sidebar:
  order: 24
---

## Question

Can a program ask a card whether a PUK is the right one, and leave the card as it was? What do a wrong and a right PUK do to the counter of PUK tries?

## When

2026-12-25, about 17:00 UTC.

## Verdict

**On this card, yes. The right PUK was accepted and stayed the same. A wrong one cost a try, and the right one after it gave all three tries back.**

## Method

One YubiKey of firmware 5.8.0, its PIV application: a spare card in an external test board. The PUK was the factory one. A person ran a small test program of [atoom](https://github.com/truvity/atoom), the library that ritueel reaches cards through. The program asked the card to change the PUK to the same PUK, and read the card's own report before and after each step.

## What the setup over- and under-counts

- **One card, one firmware.** Another firmware or another card may answer differently.
- **The factory PUK only.** A PUK that was changed to a value of its own was not tried.

## Numbers

| What was sent | Result |
|---|---|
| The right PUK | Accepted. The card still reported its PUK as the factory one. |
| A wrong PUK | Refused. Two of three tries were left. |
| The right PUK after the wrong one | Accepted. Three tries were left. |
| The unblocking of the PIN with the right PUK | Accepted. |

## Not measured

- A card whose PUK is not the factory one.
- A stop or a loss of power during a change of the PUK.
- A change of the management key.
- Another firmware, and another card.

## Roads not taken

- **Spending all tries of the PUK.** The answer was not needed, and it blocks the PUK.

## Open questions

None.

## Changes made

None that stayed. The card ended with the factory PIN and PUK and all tries.

What followed from it: a stopped set-up of a root card can try the new PUK first and then the old one, once each ([record 0003](../decisions/0003-root-cards.md), rule 23). The [cards page](../reference/cards.md) says what is measured.

## Raw logs

Not published. The values that matter are in the table above.
