---
title: The attestation of an OpenPGP key on one YubiKey 5 NFC (firmware 5.8.0) names the source, the fingerprint, the serial number and the touch setting, and no PIN rule (2026-12-24)
description: Which extensions a YubiKey writes into the certificate of an OpenPGP key, how each is encoded, and what a certifier can and cannot hold a request to.
sidebar:
  order: 21
---

## Question

A YubiKey makes a certificate for a key of its OpenPGP application, the *attestation* of that key. Which extensions does the certificate hold under the maker's arc `1.3.6.1.4.1.41482.5`, how is each value encoded, and does the touch setting in it follow the setting of the card?

The hand-off contract left the encoding open, so a certifier checked only that the chain led to the maker and that the attested key was the key of the request. A key on any genuine YubiKey passed.

## When

2026-12-24. The hour is not known to this note.

## Verdict

**On this card the certificate of each of the three keys held eight or nine extensions, none critical, with values in plain DER. They say that the card made the key itself, and give the firmware, the fingerprint and creation time that are on the card, the serial number, the touch setting and the form factor. The touch value followed the setting of the card in the three settings tried. No extension speaks of a PIN rule.** So a certifier can hold a request to one card and to its touch setting, and cannot learn a PIN rule from this attestation.

## Method

One test card, a YubiKey 5 NFC with firmware 5.8.0 and factory PINs, on a Linux host, over USB with the code of `internal/smartcard` (no smart-card service). The keys were ECDSA P-384 keys that an earlier test had made on the card, in the signature, the decryption and the authentication slot; it had also written a fingerprint and a creation time for each.

1. For each touch setting in the order on, cached, off, and for each slot: the setting was written, the attestation was made (`80 FB`), and both certificates were read.
2. Every extension of the certificate of the key was printed as an object identifier, the critical flag and the bytes of the value. The card's own certificate was printed once.
3. The values were compared with the maker's page, [PGP attestation](https://developers.yubico.com/PGP/Attestation.html).

The test is `TestRealCardAttestationFields` in `internal/smartcard/usbreader`, with the build tag `realcard`. It prints the word "serial" in place of the serial number.

## What the setup over- and under-counts

- **One card, one firmware, one form factor.** Another firmware may write more or fewer extensions.
- **Only keys that the card made.** No key was imported, so the source 0 was not seen. The maker's page says that the card does not attest an imported key.
- **The two fixed touch settings were not set**, because only the deletion of the key undoes them. Their values are from the maker's page.
- **The name of the cardholder was empty.** A name with text in it was not seen.
- **The fingerprint and the time are what a program wrote.** The card does not compute them, so they show what was on the card at that moment and not that the values are right. A certifier has to compare them with the subkey.
- **What the card writes when no fingerprint was set was not measured.**

## Numbers

The extensions of the certificate of the key, `1.3.6.1.4.1.41482.5.N`. None was marked critical.

| N | Meaning | Encoding | Seen |
|---|---|---|---|
| 1 | Name of the cardholder | UTF8String | `0c00` (empty), all three slots |
| 2 | Source of the key | INTEGER | `020101` (1, made on the card), all three slots |
| 3 | Firmware | OCTET STRING, 3 bytes | `0403050800` (5.8.0), all three slots |
| 4 | Fingerprint on the card | OCTET STRING, 20 bytes | the value that was written for the key |
| 5 | Creation time on the card | OCTET STRING, 4 bytes, seconds since 1970, the highest byte first | the value that was written for the key |
| 6 | Signature counter | INTEGER | the signature slot only |
| 7 | Serial number of the card | INTEGER | not printed here |
| 8 | Touch setting | OCTET STRING, 1 byte | `00` off, `01` on, `03` cached |
| 9 | Form factor | OCTET STRING, 1 byte | `01` |

The maker's page also gives 0 for the source of an imported key, 2 for a touch setting that is on and permanent, 4 for one that is cached and permanent, and the extensions 10 (FIPS) and 11 (CSPN). None of these was seen.

| Certificate | Subject |
|---|---|
| Signature key | `CN=YubiKey OPGP Attestation SIG` |
| Decryption key | `CN=YubiKey OPGP Attestation DEC` |
| Authentication key | `CN=YubiKey OPGP Attestation AUT` |

The card's own certificate held extension 3, the two key identifiers and the basic constraints of a CA with path length 0, and no serial number under the arc.

The encoding differs from the PIV application, where the firmware, the policies and the form factor are raw bytes with no DER around them ([the contract](../reference/hand-off-contract.md#piv)).

## Roads not taken

- **Reading a parser of another project.** The maker's page and the bytes of a card were enough, and a copied reading would not have been a measurement.
- **Importing a key to see the source 0.** The maker's page says that there is no attestation to read.
- **Setting a permanent touch setting.** It stays until the key is deleted, on a card that other tests use.
- **Older firmware.** Firmware before 5.7.4 chains to another root, which ritueel does not carry.

## Open questions

1. **What are the extensions 4 and 5 before a program writes a fingerprint and a time?** A: make a key and attest it at once, on a test card (pro: shows whether all zeros occur; con: one more key made). B: refuse all zeros without a measurement (pro: no work, and the stricter reading; con: a requester that attests too early learns it from a refusal). Built: B. Recommendation: do A when a test card is next in use.
2. **Do the extensions 10 and 11 occur, and are they critical?** A: read a FIPS card (pro: closes the gap; con: such a card is needed). B: name an extension that is not known and refuse a critical one. Built: B; the words of the plan and the text of `check request` name it. Recommendation: keep B until someone has such a card.

## Changes made

On the test card only: the touch setting of its three test keys was changed three times and ended as off, and the card's stored attestation certificates of the three slots were written again. No key was made or deleted, and no PIN was changed.

What followed from it: the certifier reads the extensions and refuses evidence that does not fit the subkey, the card or the least firmware ([the contract](../reference/hand-off-contract.md#openpgp-card)).

## Raw logs

Not published. The values that matter are in the tables above.
