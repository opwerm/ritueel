---
title: Rotate
description: Rotating replaces a key with a new one. It is needed on an event, and for a key in software after three years at most. It asks work of everyone who trusts it.
sidebar:
  order: 16
---

**Rotating means a new key replaces the old one.** It is a larger event than [re-signing](/learn/re-sign/), because everything that trusted the old key has to learn about the new one.

## When to rotate

| Reason | Example |
|---|---|
| **An event** | An advisory about the card, its firmware or the cloud key service that affects the key; the deprecation of its algorithm; a lost card, or one at its end of life; a suspected compromise; a change of key store (from a file to a card); a change of who holds the key. |
| **Age, for a key in software** | After at most three years, whatever else happened. |

**What ages a key depends on where it lives.** A key in a file can be copied and read without leaving a trace, so a calendar limit bounds how long an unnoticed copy stays useful. Three years is the top of the cryptoperiod that NIST SP 800-57 Part 1 gives a private signing key, and a forced rotation also keeps the rotation path practised: a path used only in an emergency is a path that has never been tested. A key born on a card or in a cloud key service cannot be copied, so the calendar adds nothing; what ends it is something that happens to the device, the service or the algorithm. In 2024 a side channel in the ECDSA code inside some security keys let someone with physical access and specialised equipment recover the private key; the devices took no firmware update, so the remedy was a new device and a new key. The rule is [record 0002](../decisions/0002-where-a-key-lives.md), rule 16: a key on a card is replaced on an event, not by calendar. The sources are in [a research note](/research/earlier-records-two-sources-2026-11-11/#the-2024-side-channel-in-a-cards-signature-code).

**So every yearly ceremony includes a review of the advisories** for the cards, the services and the algorithms you use, and the record says you did it. An advisory is the one event you can miss by not looking ([record 0007](../decisions/0007-changing-and-losing-a-root.md)).

## Why not every year

A key that is sound and in good hands gains nothing from being replaced. Every rotation asks every holder and every verifier to do something, and each of those is a chance to get it wrong. So sound keys are re-signed, not replaced.

## Why not never

A key that is never replaced is exposed for longer, runs on algorithms that age, and leaves the replacement procedure a mystery for the day it is needed in a hurry.

## What rotation looks like

For an intermediate:

1. The holder makes a new key where it will live, and sends a request with proof of where it lives.
2. At a ceremony the root signs it.
3. The system switches to the new key. For a time both certificates exist.
4. The old intermediate is retired, or revoked if the reason was compromise.

For a root key, rotating is a [transition](/learn/transitions/): create the new key, have the old one vouch for it, overlap, supersede. A root rotation is the biggest ritual there is; it is planned years ahead, which is why a root key has an expiry and the warning that goes with it.

For OpenPGP subkeys, make a new subkey, bind it, and let the old one expire or revoke it with a soft reason (*superseded*), so old signatures stay valid. Rotating the primary key means a new identity: everyone who recorded your fingerprint must record the new one, so it is the most expensive rotation.

## How others do it

| Project | Practice |
|---|---|
| Debian archive | A signing key for each release, with the new key signed by other archive keys after a fingerprint check, and announced well in advance. |
| Qubes | An offline primary key certifies a signing key for each release; developer keys expire after one year, the primary and release keys do not. |
| Tails | The same key, its expiry extended again and again, with subkeys on smartcards. |
| Linux kernel | A compromised key is revoked, and the developer signs earlier releases again with a new key. |

Two patterns follow. **Extend the same key's expiry** when the key is safe (Tails): that is re-signing. **Rotate to a new key certified by the old one** when custody changed (Debian, Qubes). A *key transition statement*, signed by both keys, lists both fingerprints and asks readers to check the new one (read from the projects' pages, 2026-11-01).

## The rule

> **Re-sign yearly. Rotate on an event; a key in software also after at most three years.** ([principle 3](/principles/))

## What can go wrong

- **The overlap is too short.** Clients that have not yet learned the new key stop working. The overlap must last as long as the slowest client you care about needs.
- **The old key is left trusted.** After the switch, retire it. A key you no longer use but still trust is a free gift to an attacker.
- **A rotation used as a reaction to a compromise without revoking.** The new key does not stop the old key from being used. Rotate and revoke.

## In ritueel

`apply` carries out a root transition from the wanted root file, and certifies a new intermediate key from a request under a declared delegation. Both come with the next version, for a company's root on root cards, tested on simulated cards only. The steps and a drill are in the [guide](/guides/rotate-a-key/).
