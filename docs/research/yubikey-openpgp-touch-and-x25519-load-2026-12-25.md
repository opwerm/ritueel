---
title: A YubiKey of firmware 5.8.0 waits 14.5 seconds for a touch, answers 6600 without one, and takes an X25519 key clamped or not (2026-12-25)
description: What the OpenPGP application of one YubiKey did with touch on and cached, and with a loaded X25519 key.
sidebar:
  order: 22
---

## Question

Does ritueel's layer for the OpenPGP application work on a card that wants a touch? What does a missed touch answer? Does the card take an X25519 key as the layer loads it?

## When

2026-12-25, from 12:02 to 12:28 UTC.

## Verdict

**On this card a touch worked for a signature, an authentication and a decipher. Without a touch, a signature and a decipher ended after 14.5 seconds with the status 6600. A cached touch served a second decipher at once, and not one 20 seconds later. The card took a loaded X25519 key, clamped and not clamped, and deciphered as the software did.**

## Method

One YubiKey of firmware 5.8.0, its OpenPGP application: a spare card in an external test board, with throwaway test keys.

1. `ritueel apply` with touch `on` made a signing key and an authentication key (both P-384), with a person at the card. Then `check history` and `status` were run, and GnuPG imported the certificate.
2. The same run was made with no touch.
3. An X25519 key was loaded into the decryption slot with the layer's own function, first not clamped and then clamped over it. The public key of the card was read, and a decipher was compared with the software.
4. With that key, a small test program that uses the same layer made deciphers with touch `on`, with and without a touch, and with touch `cached`.

## What the setup over- and under-counts

- **One card, one firmware.** Another firmware or another card may answer or wait differently.
- **An external test board.** It is not a card in a port of a workstation.
- **Throwaway keys.** No key of a person was used.
- **Versions of the tools.** GnuPG was 2.4.8. ritueel had the code of commit `67538baa` on `main`; the run without a touch was repeated with the message of commit `1e497377`.

## Numbers

With a person at the card:

| What was done | Touch setting | Result |
|---|---|---|
| `ritueel apply`, a signing and an authentication key (P-384) | `on` | One touch each, for the back-signature. The run completed, `check history` and `status` were clean, and GnuPG imported the certificate and found all five signatures good. |
| Decipher with the loaded X25519 key | `on` | The card waited in rounds of 14.5 s. A touch in a later round worked, after about 20 minutes of rounds in one session. |
| First decipher | `cached` | A touch was needed. |
| A second decipher at once | `cached` | No touch was needed (0.1 s). |
| A decipher 20 s later | `cached` | A touch was needed again. |

Without a person:

| What was done | Touch setting | Result |
|---|---|---|
| `ritueel apply` | `on` | The card answered 6600 to the signature after 14.5 s. The run stopped at `card-sign` and said "no touch was given in time (status 6600)". The attempt could be closed and a new plan made. |
| Decipher | `on` | 6600 after 14.5 s. The session still answered a read, and the tries of the PINs did not change. |
| Load of an X25519 key, not clamped, then clamped over it | | Both were taken. The card gave the right public key, and a decipher agreed with the software. The card did not refuse the attributes as the layer writes them. |

## Not measured

- A missed touch on an authentication (`INTERNAL AUTHENTICATE`).
- The exact length of the cached time.
- The touch setting `fixed`.
- Another firmware, and another card.
- Mail programs with the encryption key.
- Decryption by GnuPG through the card.
- A load by `ritueel apply`, which does not load a key yet.

## Roads not taken

- **The setting `fixed`.** It cannot be changed back while the key is there.

## Open questions

1. **How long does a cached touch last?** A: repeat the decipher at more intervals (pro: gives the number for the guide; con: a person at the card). B: rely on the maker's documentation (pro: no work; con: not measured on this application). Recommendation: A, when a person is next at a spare card.

## Changes made

On the spare card only: throwaway keys were made and loaded, and touch settings were written. After each round the OpenPGP application was reset, so the slots are empty and the PINs are the factory ones again.

What followed from it: the [cards page](../reference/cards.md), [record 0008](../decisions/0008-a-persons-own-key.md) and the model card of `internal/smartcard/openpgpcardtest` say what is now measured.

## Raw logs

Not published. The values that matter are in the tables above.
