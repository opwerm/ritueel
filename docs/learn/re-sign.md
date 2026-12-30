---
title: Re-sign
description: Re-signing gives the same key a new validity, once a year. Why it is cheap, why it is done on a schedule, and how it differs from rotating a key.
sidebar:
  order: 15
---

**Re-signing is the ordinary yearly ritual.** The key stays the same. Its authority is signed again with a later end date.

## What happens

| Chain | What is re-signed |
|---|---|
| X.509 intermediate | A new certificate over the same public key and the same subject, with a new validity. |
| X.509 root | The root certificate is issued again over the same key and subject, extended by about three years. |
| OpenPGP subkey | A new binding signature from the primary key, with a later expiry. |
| OpenPGP primary key | A new self-signature that moves its expiry. |

With GnuPG, `gpg --quick-set-expire <fingerprint> <expiry> [subkeys]` moves the expiry; it needs the primary secret key, which is why it is a ceremony.

Nothing that holds the key has to change. The intermediate keeps its private key where it lives; only a new certificate arrives. Anyone who pinned the public key still has the right pin.

## Why every year

Short validity is a safety feature. A key whose authority lasts 13 months and then ends unless somebody renews it cleans up after itself: a lost or forgotten key ages out. The yearly ceremony also keeps the people and the tool practised, so the day you need the root urgently is not the first time you have touched it in three years.

The overlap is built in. A certificate that lasts about 13 months, renewed each year, means two certificates are valid for about a month, so there is no cliff on a particular day.

## The rule

> **Re-sign yearly. Rotate on an event; a key in software also after at most three years.** ([principle 3](/principles/))

If nothing has gone wrong, no advisory touches the key, and a key in software is not three years old, re-signing is the right ritual. See [rotate](/learn/rotate/) for the other case.

## What can go wrong

- **It is forgotten.** The certificate expires and the service stops. The answer is to be warned well before: a tool that reports what expires when, with enough notice to run the ceremony.
- **The wrong key is re-signed.** If the request is not checked, you extend the authority of a key you should have retired. A ceremony shows the key's fingerprint and where it lives before the touch.
- **It is used to paper over a compromise.** Re-signing extends trust in a key. If the key may be stolen, re-signing it is the opposite of what you want.

## What is routine and what a person decides

A renewal changes nothing about who is trusted, which is why it is routine work ([principle 7](/principles/)). The test that separates the routine from the decisions: **if every byte the root will sign is fixed by the bundle and the clock, it is routine; if any byte names a key, a subject or a constraint the bundle does not already hold, a person decides.**

| Act | Card roots | Cloud root | Why |
|---|---|---|---|
| Make a root; add or retire keys | Ceremony | Ceremony: the ceremony role and the typed plan digest | It changes who is trusted ([root transitions](/reference/transitions/)). |
| Certify a new intermediate key, bind a new subkey, list a new SSH CA key | Ceremony | Ceremony | A person compares the fingerprint and the evidence of a key nobody has seen before. |
| Re-sign the same intermediate key or subkey binding, within its profile, before it expires | Ceremony: the PIN and the touch are physical. `status` reminds at 60, 30 and 14 days. | Ceremony | Every byte is fixed by the bundle and the clock. |
| Re-sign the root list, the SSH CA key list or a CRL with the same content, and rebuild the CA bundle | Ceremony | Ceremony | The same: a new validity and the next trust sequence. |
| Extend the root's own certificate and primary over the same keys | Ceremony | Ceremony | The same. |
| Revoke an intermediate, a subkey or a key | A person runs `revoke` | A person runs `revoke` | A revocation is a decision. |
| Issue a leaf certificate, or an SSH user or host certificate | Never | Never | ritueel holds no online key ([record 0001](../decisions/0001-what-ritueel-is.md)). |

A cloud root renews at a ceremony like every other root, with a person present ([record 0004](../decisions/0004-the-cloud-root.md), rule 4). A card root cannot be left to a machine: its PIN and touch are the protection, so its holder comes once a year, and the long warning is what keeps that from being forgotten.

## In ritueel

There is no `yearly` command: the end date makes a renewal a change not applied yet. `ritueel status` shows it. `ritueel apply` plans it. Once you type the first eight characters of the plan's digest, it re-signs every declared intermediate and subkey binding with the card of the year (the card that signed longest ago), extends that card's key and writes the next trust sequence. Built for a person's main key on a root card (its subkeys, the certification of the standby and the key itself) and for a company's root on root cards (its certificate, its OpenPGP primary and its root list), proven with test keys only. A cloud root renews the same way: that is built, and was never run against the real service. Not built yet for a company's intermediates: `apply` signs a new one, and no command signs the same key again. The steps and a drill are in the [guide](/guides/re-sign-yearly/), and the details of validity and extension are in [the command line](/tools/cli/#root-validity-and-its-extension).
