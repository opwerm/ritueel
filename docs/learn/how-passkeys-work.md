# How do passkeys work?

*This page is read here, in the repository. It is not a page of the site [ritueel.id](https://ritueel.id/).*

A passkey is what the FIDO2 standard calls a credential. The card makes its key pair for one site name; the private key never leaves the card, and the site keeps the public key. In a sign-in, the card signs data that begins with a hash of the site name, which the site checks. The PIN and the touch are two different checks, and the signed data says which the card did.

ritueel is early: its first version is an unsigned pre-release ([roadmap](../roadmap.md)). Nothing on this page is built. The pictures show the design and what the standards document, not a program. Firmware numbers matter: a YubiKey 5 with older firmware does less. Check these facts again before you rely on one: see [Sources](#sources).

This page is the FIDO2 side of a YubiKey 5. Read [How a YubiKey holds keys](how-a-yubikey-holds-keys.md) first. The reason: it shows what the card holds and how PIV and OpenPGP work, and it assumes the [basics](what-is-a-root.mdx#keys-from-zero). This page teaches what a passkey is, how a sign-in goes, and what the PIN and the touch protect. How a passkey on a card can open a key file is on [a key in a file](a-key-in-a-file.md). To see where passkeys sit among the places a root can live, read [choosing where a root lives](choosing-where-a-root-lives.mdx).

## Passkeys in brief

A passkey is what the FIDO2 standard calls a credential. The card makes a new key pair for each passkey, and each key pair is for one site name. The standards call the site name the relying party ID. It is usually a domain name such as `example.com`. The private key never leaves the card: the card keeps it, or rebuilds it inside itself from a key handle (see the table). The site keeps the public key. A passkey works for its own site name only. The card offers it to no other site name.

There are two kinds, and the difference matters for a loss:

| | Kept on the card | Not kept on the card |
|---|---|---|
| Also called | discoverable; the older name is resident key | non-discoverable |
| Where it lives | On the card, with the site name, an account id and a display name | Nowhere on the card: Yubico states that no information is stored on the YubiKey |
| How many | At most 100 (firmware 5.7.4 and later; 25 before; Yubico firmware 5.7 page) | No limit |
| Who keeps the key handle | Nobody; the card finds the passkey by site name | The program or site that asked for it, and it must hand the key handle back each time |
| After a FIDO reset | Erased | Stops working |

![Two panels side by side. On the left, a card holds three records, each with a site name, an account id and a private key. The site name example.com points at the first record. On the right, a card holds only one small secret. The site or the program keeps the key handle and hands it back into the card, which rebuilds the key each time.](../figures/two-kinds-of-passkey.svg)

Two kinds of passkey. Kept on the card, the card holds the whole record (100 at most from firmware 5.7.4). Not kept, the card holds one small secret and rebuilds the key from the key handle that someone else keeps. The facts come from Yubico and OpenSSH (see [Sources](#sources)).

The card rebuilds a passkey that is not kept on it from a **key handle**. The standards call the key handle the credential id. It is a blob that the card gave out when the passkey was made. A passkey kept on the card can be deleted one by one, with the PIN, from firmware 5.2.1. A new card has no FIDO2 PIN (Yubico FIDO page).

**A secret from a passkey.** A program can also ask a card for a secret that only that passkey on that card makes for a given input. The standard calls it hmac-secret, and browsers call it PRF. The card refuses to give it without a touch. The same passkey with the same input gives the same secret. The secret depends on whether the PIN was checked, not on the PIN's value (CTAP 2.2, section 12.7; Yubico's hmac-secret deep dive).

**What the card says when a passkey is made.** Its attestation carries the model identifier (the AAGUID). Yubico states that a serial number is not shared (Securing WebAuthn with Attestation). With enterprise attestation, the serial number can be sent to a site that the card's list names: from firmware 5.7 (Yubico FIDO page). A FIDO reset turns it off again. `ykman` turns it on. Compare [PIV](how-a-yubikey-holds-keys.md#one-piv-slot-up-close): a PIV key's certificate names this card's serial number, and a passkey's names only the model.

**One loss ends every passkey.** One FIDO reset wipes every passkey on a card. Yubico's guide to PRF says a lost authenticator means lost data, and recommends wrapping a key for several authenticators.

**A synced passkey is a different thing.** Its private key is copied, encrypted, to your other devices through a cloud account. The key can be recovered through the account. The card's guarantee that the key stays in one place is gone. NIST bars syncable keys at its highest assurance level for that reason (SP 800-63B-4). So a synced passkey is not a root-level key store.

## Passkeys up close

The brief section says what a passkey is. This one follows a passkey through its life. It covers what one holds and why a hundred do not get in each other's way. It also covers what the PIN and the touch guard, and how a sign-in goes. The sources of this part are listed under [Sources](#sources).

### One passkey, and why a hundred do not collide

A passkey kept on the card is one record. The record holds a private key, the site name and an account id (the standard's "user handle"). The record also holds, in the standard's words, other information the card may keep to show you, such as a display name. The standard calls this information "otherUI" (WebAuthn Level 3, the public key credential source). Two things keep a hundred such records apart.

- **Each has its own key pair.** Using one passkey never touches another.
- **Each is bound to one site name.** The card offers a passkey to the site it was made for only. What the card signs begins with a hash of that site name. The site checks that hash together with the challenge it sent (WebAuthn Level 3, "Relying Party Identifier" in section 4, sections 6.1 and 7.2). So a signature made for one site fails the check at any other.

Two accounts at the same site are two passkeys with the same site name and different account ids. The reason: the standard says authenticators map pairs of site name and user handle to credential sources (WebAuthn Level 3).

### Kept on the card, or rebuilt from a key handle

**Kept on the card.** A site can ask the card, "do you have a passkey for `example.com`?" without knowing who is signing in. That is how a sign-in with no user name works (Yubico FIDO page).

**Not kept on the card.** OpenSSH's notes explain how this works for U2F hardware. From its one small secret and the key handle, the card works out the private key each time it is asked. So the card needs almost no storage and can serve any number of passkeys. And the handle must be supplied for every use (OpenSSH, PROTOCOL.u2f).

Two results follow.

- **The key handle is useless alone, and the card is useless without it.** The handle is no key. The card cannot find a passkey whose handle it is not given.
- **The site must know who you are first.** The standard says the site must manage the handle's storage and discovery. It also says the site must be able to first identify the user in order to find the handle to supply. Both are in WebAuthn Level 3, "Server-side Public Key Credential Source".

In the design, the passkey that ritueel uses is of this second kind. Its decision record says that this passkey "stores nothing on the card". That record does not say where the key handle is kept, and neither does this page. This is not built yet: see [Not built yet](#not-built-yet).

### What the PIN and the touch protect

The two are different checks, and the card says which it did. The answer is in the signed data as two flags: *user present* (the touch) and *user verified* (the PIN) (WebAuthn Level 3, section 6.1). The site decides whether it requires the PIN. If it does not, it ignores the second flag (section 7.2, verifying an assertion).

| | Shows | Does not show |
|---|---|---|
| **The touch** | Someone is at the card now, as for [a PIV signature](how-a-yubikey-holds-keys.md#how-a-piv-signature-happens). | Who it is, or which passkey it was for. |
| **The PIN** | The person knows the FIDO2 PIN. One PIN guards every passkey on the card. | Who the person is. It shows only that they know the PIN. |

What each protects, in a loss:

- **A thief with the card and no PIN** cannot sign in with a passkey that requires the PIN.
- **The same thief can still wipe the card (a FIDO reset needs no PIN),** so the PIN protects use, not existence.
- **After a reset the sites still hold your public keys, and nothing matches them.** Yubico says the card has to be registered again with every FIDO2 site, and with every U2F site too (Yubico FIDO page).

### How a sign-in works

ritueel signs in to no site. The picture shows what the card does, so [a key in a file](a-key-in-a-file.md#a-passkey-that-opens-a-key-file) can leave the site out.

![Six panels. 1: the site sends a random challenge to the browser. 2: the browser checks the site name against the address and hands the card the name and a hash. 3: you type the PIN, if the site requires it. 4: you touch the card. 5: the card finds the passkey and signs inside. 6: the site checks the signature against the public key it saved, and the hash of its own name.](../figures/sign-in.svg)

A sign-in with a passkey, in six steps. The facts come from WebAuthn Level 3 and Yubico (see [Sources](#sources)).

Two things follow.

- **What crossed the network is useless later,** because the next challenge is different.
- **A fake site at another address** would get a signature that the real site refuses.

Next: [how a KMS key works](how-a-kms-key-works.md).

## Not built yet

- A passkey on a card that opens a key file. The passkey proof on a rehearsal card comes first.

## Sources

- The checks of outside facts on this page were made on 2026-11-10 and again on 2026-11-11, in Yubico's documentation, in the FIDO and WebAuthn standards and in tool source. They were not repeated since; check again before you rely on one. Nothing was measured on a card.
- Read 2026-11-10, except the lines that say 2026-11-11.
- The facts of "Passkeys up close" were read on 2026-11-11 in the WebAuthn standard, in Yubico's documentation and in OpenSSH's notes. The figure "Two kinds of passkey" rests on Yubico and OpenSSH, read 2026-11-11. The figure of a sign-in rests on WebAuthn Level 3 and Yubico, read 2026-11-11.
- [Record 0002](../decisions/0002-where-a-key-lives.md), rule 19: the passkey that opens a key file "stores nothing on the card". This page calls that the second kind.
- Yubico, [YubiKey 5 firmware 5.7](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-firmware-5.7.html): 100 passkeys from firmware 5.7.4.
- Yubico, [YubiKey 5 FIDO](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-apps-fido.html): PIN, tries, reset, deleting a passkey, nothing stored for a passkey not kept on the card, enterprise attestation from firmware 5.7. Read again 2026-11-11 for sign-in with no user name, and for registering again with every site after a reset. The page still says "up to 25 resident keys" (older text); the firmware 5.7 page gives 100 from firmware 5.7.4.
- Yubico, [hmac-secret deep dive](https://developers.yubico.com/WebAuthn/Concepts/PRF_Extension/CTAP2_HMAC_Secret_Deep_Dive.html), [Developer's Guide to PRF](https://developers.yubico.com/WebAuthn/Concepts/PRF_Extension/Developers_Guide_to_PRF.html) (a lost authenticator means lost data) and [Securing WebAuthn with Attestation](https://developers.yubico.com/WebAuthn/Concepts/Securing_WebAuthn_with_Attestation.html).
- FIDO Alliance, [CTAP 2.2](https://fidoalliance.org/specs/fido-v2.2-ps-20250714/fido-client-to-authenticator-protocol-v2.2-ps-20250714.html): section 12.7 (hmac-secret) and section 6.6 (reset).
- W3C, [WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/): the site name (relying party ID) and the credential. Read again 2026-11-11 for the public key credential source (its items, including otherUI), the server-side credential and "Relying Party Identifier" (section 4), authenticator data and its flags (section 6.1) and verifying an assertion (section 7.2: the UV flag is checked if user verification is required, and otherwise ignored).
- NIST, [SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html): syncable authenticators at the highest assurance level.
- OpenSSH, [PROTOCOL.u2f](https://raw.githubusercontent.com/openssh/openssh-portable/master/PROTOCOL.u2f), read 2026-11-11: U2F hardware derives a private key from the key handle and a small secret of the device.

Checked against the repository: 2026-12-17.
