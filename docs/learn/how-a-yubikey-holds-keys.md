# How does a YubiKey hold keys?

*This page is read here, in the repository. It is not a page of the site [ritueel.id](https://ritueel.id/).*

A YubiKey 5 keeps keys in separate applications, each with its own keys and its own lock. PIV has 24 key slots, OpenPGP has 3 keys, and FIDO2 keeps passkeys. The private key in a PIV slot can never be read out, and the card can vouch for a key that it generated. If the PIN and the PUK are both blocked, only a PIV reset is left, and it deletes the key in every slot.

Early: version 0.2.0 is an unsigned pre-release, and only part of this page is built: see [Not built yet](#not-built-yet). The pictures show what Yubico documents, not a ritueel tool. Firmware numbers matter: older firmware does less. Check these facts again before you rely on one: see [Sources](#sources). Measurements on cards are in the [research notes](../research/index.md).

You are told the root is "on a YubiKey". What is in that card, what can wipe it, and what can it prove? This page opens a YubiKey 5 and shows what it holds, what limits it and how a signature happens.

This page assumes the [basics](what-is-a-root.mdx#keys-from-zero) and [the custody chain](custody-chain.md). It is link 1 of that chain, the card that holds a root. The page on [how a KMS key works](how-a-kms-key-works.md) asks the same questions of a cloud key.

## What is inside

A YubiKey 5 carries several applications: one-time codes, OATH and U2F among them. Three hold keys that matter here: PIV, OpenPGP and FIDO2. PIV (Personal Identity Verification) is the smart-card part. Yubico describes the applications as separate, with separate storage for keys. A PIV reset has no effect on other applications such as FIDO.

![A YubiKey 5 drawn as one card with three compartments and a wall between each two, marked separate storage. PIV holds 24 slots, and apart from them the factory key f9; its lock is a PIN, a PUK and a management key. OpenPGP holds three keys, to sign, to decrypt and to authenticate; its lock is a PIN and an Admin PIN. FIDO2 holds passkeys; its lock is one PIN.](../figures/inside-a-yubikey.svg)

Each application has its own keys and its own lock. Source: Yubico (see [Sources](#sources)).

| Application | Holds | Its lock |
|---|---|---|
| PIV | 24 key slots, plus one factory key (slot f9) that vouches for the others. A certificate can sit beside each key. | A PIN (6 to 8 characters), a PUK that unblocks the PIN, and a management key for writing slots |
| OpenPGP | 3 keys: one to sign, one to decrypt, one to authenticate | A PIN and an Admin PIN |
| FIDO2 | Passkeys. Up to 100 kept on the card (firmware 5.7.4 and later; 25 before). | One PIN |

PIV and OpenPGP use the smart-card interface of the card, and only one program can hold it at a time. FIDO2 has its own interface, HID.

**PIV: tries and wipes.**

- Three wrong PINs block the PIN. The PUK unblocks it, and three wrong PUKs block the PUK.
- The counters can be set from 1 to 255, for PIN and PUK together. Setting them resets both to their defaults.
- If both are blocked, only a PIV reset is left. It is possible only then, and it deletes the key in every slot.

**FIDO2: tries and wipes.**

- Three wrong PINs in a row need the card unplugged and plugged in again. Eight in a row lock the FIDO2 application.
- A FIDO reset needs no PIN. Plug the card in, ask within about ten seconds, and touch. It removes the FIDO2 PIN and every passkey, and it resets U2F too.
- The FIDO2 PIN is separate from the PIV PIN on a YubiKey 5.

## What is fixed, and what you can change

| | PIV: 24 slots | OpenPGP: 3 keys |
|---|---|---|
| **Read a private key out** | Never | Never |
| **Number of places** | Fixed | Fixed |
| **Make a key on the card** | Yes, in each of the 24 slots | Yes, for each of the 3 |
| **Load a key from outside** | Yes, in each of the 24 slots. A copy may exist, and the card cannot vouch for it. | Yes, for each of the 3. The same limits hold. |
| **Replace a key** | Yes. The old key is gone. | Yes. The old key is gone. |
| **Bring a key to another place** | To another slot of the same card, from firmware 5.7. Its certificate stays behind. | No |
| **Change the touch rule of a key** | Never | Yes, unless it was set to "fixed" |
| **Change the PIN** | Yes | Yes |
| **Reset** | Deletes the keys of this application only | Deletes the keys of this application only |

The firmware of a card is fixed too. Two things are easy to mix up:

- **Three or twenty-four.** The three places belong to OpenPGP, the part that `gpg` uses. The command `keytocard` of `gpg` loads a key from the computer into one of these three. The 24 places belong to PIV.
- **The factory key f9.** It is not one of the 24. It can be overwritten, and the original cannot be brought back, so leave it alone.

ritueel makes a key on the card, or in the cloud key service, where it will live. It loads only one kind of key onto a card, the encryption subkey of a person ([record 0002](../decisions/0002-where-a-key-lives.md), rule 2).

## One PIV slot, up close

A slot is a numbered place for one private key. Four things belong to it.

![One PIV slot with its four parts side by side. The private key sits in a box that it cannot leave. A certificate may sit beside it, or not. Two rules follow: the PIN rule (always, once or never) and the touch rule. The last part is what the key can do: sign, or exchange a key.](../figures/one-piv-slot.svg)

A slot holds one private key, an optional certificate, and two rules fixed at birth. Source: Yubico (see [Sources](#sources)).

- **The private key** is generated on the card or imported, and can never be read out. A key born on a card has no copy.
- **Certificates:** all of them share about 50,000 bytes.
- **The PIN rule and the touch rule** are chosen when the key is made or loaded and can never be changed after. "Once" means once per session: until the card is unplugged or another application is used. "Always" means the PIN is asked right before every use. "Cached" touch means a touch counts for 15 seconds.
- **The kind of key:** sign, or agree on a shared secret (for decryption). P-256, P-384 and RSA-2048 are on every YubiKey 5. RSA-3072, RSA-4096, Ed25519 and X25519 need firmware 5.7 or later. Ed25519 signs the whole message.

| Slot | Standard name | Asks for the PIN by default | Note |
|---|---|---|---|
| 9a | authentication | once per session | Meant for signing in. |
| 9c | digital signature | every time | Meant for signing as an authority. |
| 9d | key management | once per session | Meant for decryption. |
| 9e | card authentication | never | Signs with no PIN by default. Keep it empty unless that is wanted. |
| 82 to 95 | retired key management (20 slots) | once per session | Extra slots, with no special meaning of their own. |
| f9 | attestation | not applicable | The factory key that vouches for the others. Never replace it. |

The default only applies when a key is made without stating a rule. The numbers are hexadecimal: 82 to 95 is twenty slots.

## How a PIV signature happens

![Six panels. 1: the program picks the PIV application on the card. 2: you type the PIN and the program sends it, if the slot's rule asks for it. 3: the program sends a digest and the slot number. 4: you touch the card, if the slot's rule asks for it. 5: the card signs inside, and the key does not move. 6: the card returns the signature.](../figures/piv-signature.svg)

The five steps of a PIV signature, the last one drawn as two. The PIN and the touch happen only if the slot's rule asks for them.

Three things follow:

- The card sees a digest (Ed25519: the whole message). It cannot show what it signs, so trust the program that builds it.
- A touch says that someone is at the card. It does not say which slot, or what for.
- Only one program can hold the smart-card side at a time. A card that `gpg` is using is closed to a PIV tool, and the other way round.

## The limits that shape a design

- **One PIN for all 24 slots.** Storing the management key PIN-protected is a convention of ykman and other tools, not a firmware feature. When it is stored that way, whoever knows the PIN can authenticate as manager and overwrite or delete any slot. The management key authority is all-or-nothing, not scoped per slot. The slots are one area of trust, not twenty-four.
- **A blocked card can lose everything.** Three wrong PINs block the PIN. The PUK unblocks it. If both are blocked, only a reset is left, and it deletes every key.
- **The rules of a PIV key never change after birth:** not the PIN rule and not the touch rule. The firmware of the card cannot change either. Cards older than firmware 5.7 have a known weakness in ECDSA signing.
- **No key leaves the card.** So two cards, each with a key born on it, hold two different keys.
- **The card can vouch for a key.** For a key generated on it, the card issues a certificate. The certificate states that the key was made on this card, with this serial, this firmware, this PIN rule and this touch rule. Anyone can ask for it without the PIN. An imported key cannot get one.
- **The card can describe itself.** From firmware 5.3 it reports, per slot, the kind of key, the rules, whether it was generated or imported, and the public key.
- **One key can be deleted or moved** to another slot from firmware 5.7. Before that, a slot could only be overwritten, or wiped by a PIV reset.

## The other two applications

**OpenPGP.** Three keys and no more: sign, decrypt, authenticate. So one identity per card. `gpg`, `git` and SSH through `gpg-agent` use it directly, without a PKCS#11 module, which a key in a PIV slot needs. Each key has its own touch setting. A key made on the card can be vouched for, as in PIV. Kinds: RSA up to 4096, P-256, P-384, P-521, Ed25519 (to sign and authenticate) and X25519 (to decrypt).

**FIDO2 (passkeys).** Passkeys have their own page: [How passkeys work](how-passkeys-work.md).

## What each place is good for

In the design, each job below has the place that the table names.

| Job | Where | Why there |
|---|---|---|
| A root key (X.509 root or OpenPGP primary) | The bundle's row of the slot map: an X.509 root key slot and an OpenPGP primary slot; PIN always, touch always | The card can vouch for the key, and the rules hold at every use ([record 0003](../decisions/0003-root-cards.md)) |
| Daily git signing and SSH sign-in | The OpenPGP application: a signing subkey and an authentication subkey | `gpg`, `git` and `ssh` use it without extra tools ([record 0008](../decisions/0008-a-persons-own-key.md)) |
| Opening the key file of a software key | A passkey (the next page explains the kinds) of the kind the card does not keep, on each card named as a way to open the file | The holder types a PIN and touches the card. The file also has a recovery key, an age identity in a passphrase-protected file kept apart from the cards, so a lost card does not lock the file; a holder without cards uses a passphrase ([record 0002](../decisions/0002-where-a-key-lives.md), rules 19 to 22); decided, not yet proven; [how a passkey opens a key file](a-key-in-a-file.md#a-passkey-that-opens-a-key-file) |

All three are designs, not built tools: see [Not built yet](#not-built-yet). For the same question asked of a cloud key, read [how a KMS key works](how-a-kms-key-works.md).

Next: [how passkeys work](how-passkeys-work.md).

## Not built yet

- The OpenPGP-card store beyond a day-to-day card's subkeys and encryption key: planned ([roadmap](../roadmap.md)). Making the signing and authentication subkeys on a card, and loading the encryption key, are built.
- The PIV store for intermediates: planned. Keys on root cards are built and proven with test keys only.
- Opening a key file with a passkey on a card: decided, not yet proven.

## Sources

The readings below were made on 2026-11-10 in Yubico's documentation, in the FIDO and WebAuthn standards and in tool source. They were not repeated since. Check again before you rely on one.

- Yubico, [YubiKey 5 applications](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-apps-index.html): applications are separate, with separate storage for keys.
- Yubico, [YubiKey 5 PIV](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-apps-piv.html), [YubiKey 5 firmware 5.7](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-firmware-5.7.html) (key kinds, move and delete: "5.7.x and later" in its summary, "As of 5.7.4" in its command tables; the tool ykman checks 5.7.0 for both; 100 passkeys from 5.7.4), [PIV certificate slots](https://developers.yubico.com/PIV/Introduction/Certificate_slots.html), [PIV admin access](https://developers.yubico.com/PIV/Introduction/Admin_access.html) (the management key authority is all-or-nothing, not scoped per slot), [PIV PIN, PUK and management key](https://docs.yubico.com/yesdk/users-manual/application-piv/pin-puk-mgmt-key.html), [PIV PIN and touch policies](https://docs.yubico.com/yesdk/users-manual/application-piv/pin-touch-policies.html), [PIV attestation](https://docs.yubico.com/yesdk/users-manual/application-piv/attestation.html) and [keeping track of keys](https://docs.yubico.com/yesdk/users-manual/application-piv/keeping-track.html) (the 5.3 metadata).
- Yubico, [PIV slots](https://docs.yubico.com/yesdk/users-manual/application-piv/slots.html): the slots that take a key from outside, and what happens when f9 is overwritten; [move a key](https://developers.yubico.com/yubico-piv-tool/Actions/key_move.html) (both read 2026-12-30).
- A PIV reset has no effect on other applications such as FIDO: Yubico PIV PIN page.
- Yubico, [YSA-2024-03](https://www.yubico.com/support/security-advisories/ysa-2024-03/): the ECDSA weakness (CVE-2024-45678) of cards older than firmware 5.7.
- Yubico, [YubiKey 5 OpenPGP](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-apps-openpgp.html): the three keys and their kinds; [OpenPGP attestation](https://developers.yubico.com/PGP/Attestation.html); [ykman, OpenPGP commands](https://docs.yubico.com/software/yubikey/tools/ykman/OpenPGP_Commands.html): the touch setting of a key can change unless it is "fixed" (read 2026-12-30).
- Yubico, [YubiKey 5 FIDO](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-apps-fido.html): PIN, tries and reset. The page still says "up to 25 resident keys" (older text); the firmware 5.7 page gives 100 from firmware 5.7.4.
- FIDO Alliance, [CTAP 2.2](https://fidoalliance.org/specs/fido-v2.2-ps-20250714/fido-client-to-authenticator-protocol-v2.2-ps-20250714.html): section 6.6 (reset).

Checked against the repository: 2026-12-17.
