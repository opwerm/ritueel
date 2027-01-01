---
title: Root transitions, version 1
description: The states of a root key, adding, retiring and revoking one with their checks, the cross-certificate and the OpenPGP vouch, and the effect on trust files.
sidebar:
  order: 11
---

*Partly built. For a company's root on root cards, `apply` [adds a root key](#adding-a-root-key) and [ends one in good order](#retiring-a-root-key), and [`revoke` takes one off](#revoking-a-root-key). All three are tested on simulated cards only, and no release adds or ends a key yet. Nothing here is built for a root in a cloud: it has one key. This is the page that [record 0007](../decisions/0007-changing-and-losing-a-root.md) leaves for the rules and profiles; the code is [issue #13](https://github.com/truvity/ritueel/issues/13), in M4. The ideas are taught in [Moving from one root to another](/learn/transitions/).*

A transition moves trust from one root key to another without breaking a client that has not learned of the change. It never moves a key: the new root key is born in its key store, and an active root key vouches for it ([principle 1](/principles/)).

## The state of a root

| State | Meaning | Set by |
|---|---|---|
| `active` | On the root list. It signs, its certificate is in the CA bundle, its primary is in the keyring package, it signs its CRL, and its break-glass key is on the SSH CA key list (a root key on a card may have neither yet: record 0006, rules 29 and 55). | The first `apply`; an `apply` for an added key |
| `retired` | Ended in good order. It is in none of those trust files. What it certified is still certified by another active root key. | An `apply` once the wanted retirement date is reached |
| `revoked` | Ended by loss, theft or compromise. As retired, and its revocation signature is published beside the keyring. | `revoke` |

There is no state for the overlap. **An overlap is the time in which a root key and the root key that replaces it are both `active`.** The wanted root file says what the new key replaces and until when ([below](/reference/transitions/#in-rootjson)).

## The target

The number of active root keys the holder wants is the **target**: the number of keys in the wanted root file (the first `apply` makes 2 keys for two cards and 1 for a cloud root). It is not stored. `status` compares it with the number of active root keys:

| Active root keys | Finding | Level |
|---|---|---|
| Fewer than the target | `root-set`: the set is short, so it names the root keys that are missing. | alert (11) |
| More than the target, until the overlap ends | `root-overlap`: the date the overlap ends, and the root keys involved. | notice (10) |
| More than the target, after that date | `root-overlap`: the overlap is overdue. | alert (11) |

A key that has a day of its end does not count for the target. During an overlap, `still-needed` names each thing that depends on the old key alone. It is a notice before the day and an alert after it, so there is time to bring the new requests.

A key added with no key to replace grows the set, and a retirement with no replacement shrinks it. Neither is done by accident: the target is the number of keys in the wanted root file.

## The commands

An X.509 root key is not renamed: its name is inside the certificate and every intermediate names it as issuer. A new name is a new key: add it to the wanted root file, overlap it, then retire the old key ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 4).

| Change | What you do | Needs | Writes |
|---|---|---|---|
| Add a root key | Write the key in the wanted root file. To replace a key, name it and give the day the overlap ends. Then run `ritueel apply`. | The card, or the KMS roles, of the new key, and the card or role of every active root key. A root key that cannot come is revoked first. | The new root key; its vouches; the next trust files. |
| Retire a root key | Nothing, when the key that replaces it named the day. For another day, or for a set that gets smaller, write the retirement date and a reason at the key. When that day is over, run `ritueel apply`. | The card or role of every active root key, the retired key included. | A ceremony record, and the next trust files without the key. |
| Revoke a root key | Run `ritueel revoke KEY...` ([Commands](/reference/cli/)). | The card or role of every other active root key, the stored revocation signature, and the stored removal authorisation of the key, also when the key can sign (when it is lost and the key can sign, the key signs the list itself and `revoke` warns). | The next trust files without the key. |

Changing the root keys requires every current root key, or a root key's stored removal authorisation ([the root list](/reference/root-list/#who-signs)). When a key is added or retired, each root key signs the new root list in the same ceremony, with a touch on a card, and the plan counts them. With two cards, adding and retiring a root key are two-card ceremonies; the yearly ceremony stays a one-card ceremony, because its list has the same root keys. `revoke` is no ceremony and reads no plan: the other root keys sign the new root list, which carries the removal authorisation of the revoked key ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rules 11 and 12).

The end of the overlap is a wanted end date, a day in UTC, with no default: how long the overlap must last is the time that the slowest client you care about needs, and only the holder knows it ([Moving from one root to another](/learn/transitions/)). The vouching root key is the key on the card of the year unless the holder names another card, with the reason recorded, as for every ceremony.

### Adding a root key

*Built for a company's root on root cards ([the plan, the record and the checks](/reference/ceremony-record/#an-added-root-key)). A key in a cloud and the SSH CA key are not built.*

You write one more entry in `root_keys` of [`ritueel.yaml`](/reference/bundle/#ritueelyaml) and the file of its card. To replace a key, the entry also has `replaces` and `overlap_until`. `apply` adds one key in one ceremony, and it does so last: a waiting request for an intermediate and a renewal that is due come first. The first line of the plan names every card that you need, and they are used one after the other. This ceremony ends no key: the key that is replaced signs on until [it is retired](#retiring-a-root-key).

Refused with `root-absent` unless every active root key can sign the next root list, and with `root-returns` when the pin of the new key, or its OpenPGP fingerprint under another pin, is one that an earlier root list of the bundle held ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 54): a key that left never returns, so a holder who wants its place makes a new key with a new label.

1. The plan names the births ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md)): the new root's X.509 root key, OpenPGP primary and break-glass SSH CA key, with their revocation signatures and the removal authorisation ([Revocation material](/reference/revocation-material/)). In a [certificate root](/reference/ceremony-record/#a-certificate-root) there is no OpenPGP primary, so there are no revocation signatures.
2. The new root's own certificate and self-signature are signed by the new keys. A new key on a card signs no CRL yet ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 55).
3. The vouching root key signs the cross-certificate and the OpenPGP certification below, with a touch each on a card (a cloud root key signs on the typed digest and the role session), and the new fingerprints have been shown before the signature.
4. Every active root key and the new root key sign the next root list, which holds them all; the vouching root key signs the next CRL; the CA bundle, the SSH CA key list and the keyring are built with the new root key.

### Retiring a root key

*Built for a company's root on root cards ([the plan, the record and the checks](/reference/ceremony-record/#the-end-of-a-root-key)), and tested on simulated cards only.*

The day comes from the wanted files. It is `overlap_until` of the key that replaces this one, or `retire_on` at the entry of the key itself, with `retire_reason` ([`root_keys`](/reference/bundle/#ritueelyaml)). The key ends once that day is over in UTC, and only by a ceremony: until then it signs as before. `apply` plans the end of one key, alone, after a waiting request, a new root key and a renewal that is due. When two keys are due, the first by label ends first, and the next `apply` ends the other. A key that is held stops no other work: the plan of a renewal goes on and says what holds the key.

**What another entry says.** `replaces` and `overlap_until` of a key that is made are those that its ceremony recorded, or a later day. When they were taken away or changed, the key does not end (`target-required` or `overlap-open`) and no root key is added until the entry is right again. A renewal and a request go on, with a note. `status` and the calendar keep the day that was recorded.

**Who signs until then.** A key that has an end day signs no request by itself while another active key without one can sign: a new certificate would keep it. The key that signed longest ago signs in its place, and the reason is recorded as `root_reason`. A person may still name the key with `--with`, and the plan then says until when that keeps it. The yearly renewal and the vouch for a new key stay with the card of the year ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 16). The plan of such a renewal has a note.

**The card of every root key is needed, the old one too** ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 18): a host that holds the old list takes the new one because every key of the old list signed it. The plan is judged again after the yes. No removal authorisation is used, and nothing on the old card changes.

The plan leaves the retirement out, with the reason, unless all of these hold:

| Check | Code |
|---|---|
| At least one other root key stays active. | `last-root` |
| Every active root key, the key to retire included, can sign the next root list. A root key that cannot is revoked instead. | `root-absent` |
| The root key is replaced by an active root key (named in the wanted root file), or the holder has said that the set gets smaller. | `target-required` |
| The overlap has ended (the wanted end date has passed). A key is retired earlier only when the holder moves the date and records a reason. | `overlap-open` |
| Nothing depends on this root key alone: every declared delegation has a certificate, or a binding, from another active root key over the same key, valid for at least 30 more days. For a person's primary: each capability (sign, authenticate, encrypt) has a live binding under the new primary. | `still-needed` |

What cannot be known holds the key: a declared delegation with no certificate, a file of the trust set that this program does not know, and a certificate of the old key that is still valid, also when no wanted file declares it any more. A delegation of an OpenPGP subkey or of an SSH CA key holds it too, because no other root key can carry one yet. Two certificates of the key for one delegation are one line, which says how many there are and when the last one ends. For a delegation that no wanted file declares, write its wanted file again first: `apply` signs no request without one.

`still-needed` lists what is missing. The fix is the next `apply`, with a fresh request for each delegation over its same key, which an OpenPGP subkey also needs when a new primary joined after the subkey's request ([the contract](/reference/hand-off-contract/#the-request-1): a request back-signs for every active primary). The retired root key's certificate is no longer in the CA bundle, its CRL is no longer written, and its primary leaves the keyring package. Each [cross-certificate](#the-x509-cross-certificate) for it that has not ended is [revoked](/reference/crl/#when-a-root-key-signs-its-crl) by the key that signed it, in the same ceremony. The list that retires the key is signed by the retired key too and carries no removal authorisation for it and names no key, so it is not a way back for a host that took a thief's list. A retired root key is no longer on the list, so no list can remove it again; a host that is behind and took a thief's list signed with a copy of it needs the operator's way back ([the root list](/reference/root-list/#how-a-host-reads-it)).

### Revoking a root key

It never waits for anything but the stored revocation material, because it is the emergency exit.

It is built for a company's root on root cards ([the command](/reference/cli/#revoke-for-a-companys-root-key)). The built form takes one key and always needs the stored files of its birth: both of them, or the removal authorisation alone for a key of a certificate root. The [CRL](/reference/crl/#when-a-root-key-signs-its-crl) of the revoked key leaves the trust set. Each key that stays signs the new root list, and before it its own next CRL when it has one. During an overlap two keys stay, so the cards of both are needed. Not built: a revocation without the removal authorisation, several keys at once, a key in a cloud and the SSH CA key list. An intermediate that the revoked key had certified is certified again over the same key with a new request ([renewing an intermediate](/reference/ceremony-record/#renewing-an-intermediate)), and until then `status` reports it as critical, and `apply` names the service that must send the request.

A new root key takes the empty place: it has a new label and no `replaces`. `apply` refuses a card that held a revoked root key (`card-unknown`), also when the card was found again.

| Check | Code |
|---|---|
| At least one other root key stays active, and it can sign. | `last-root` |
| Every other active root key can sign the next root list. | `root-absent` |
| The file's digest equals the digest the bundle holds for this root key and reason, and its signature verifies over the root key's primary. | `revocation-mismatch`, `revocation-invalid` |
| Its stored removal authorisation has the digest the bundle holds and a signature that verifies over its pin ([revocation material](/reference/revocation-material/#the-removal-authorisation)). It is needed also when the root key can sign the new list: a host that took a thief's list takes the revoke list only if the list names the key in `removals` ([the way back](/reference/root-list/#how-a-host-reads-it)). When the authorisation is lost and the root key can sign the new list, `revoke` goes on without it: the key signs the list itself, the list names no key, and `revoke` warns that a host that took a thief's list will not take it. | `revocation-mismatch`, `revocation-invalid` |

It then writes a root list without the root key, signed by the other root keys, and by the revoked key only when its authorisation is lost, and carrying its removal authorisation, a CA bundle, a keyring and an SSH CA key list without it, and stops writing the root key's CRL. Each other root key that has a CRL, or that vouched for the revoked key, signs its next CRL too, and that CRL [revokes the cross-certificates](/reference/crl/#when-a-root-key-signs-its-crl) of the revoked key that have not ended. A vouch by or for the revoked key is not in the new set. A vouch between two keys that stay is carried on, byte for byte, until it ends. The revocation signature stays with the holder, outside the bundle, and is published beside the keyring package, not in it ([record 0009](../decisions/0009-release-keys-and-the-keyring.md), rule 18). What the root key alone had certified is **not** re-certified here: `status` reports each such intermediate as critical until a ceremony certifies it again, over the same keys ([A lost root card](/guides/lost-root-card/)).

When `revoke` is given several keys, each key needs its stored removal authorisation or, when that is lost, must be able to sign the list itself, and `revoke` warns for that key. If one key has neither, `revoke` refuses and writes nothing.

## The vouch

Both vouches are signed by the vouching root key, at the ceremony that adds the key, and are published in `vouches/` of the trust set. They are not trust anchors and are in no CA bundle.

### The X.509 cross-certificate

`vouches/x509-<new>-by-<signer>.pem`, one certificate in PEM (RFC 7468).

| Field | Value |
|---|---|
| Version, serial | 3. A positive number of at most 20 bytes with at least 64 random bits. |
| Signature | `ecdsa-with-SHA384`, by the vouching root key. |
| Issuer | The subject of the vouching root key's current certificate. |
| Subject | The subject of the new root key's certificate. |
| Subject public key | The new root key's public key. |
| Validity | `notBefore` is the ceremony time. `notAfter` is 13 calendar months later, as for an intermediate. It is made again by each yearly ceremony while the overlap lasts. |
| Basic constraints | Critical. `cA` true, no path length. |
| Key usage | Critical. `keyCertSign` and `cRLSign`. |
| Subject key identifier | The new key's, as in the [root certificate profile](/reference/bundle/#the-root-certificate). |
| Authority key identifier | The vouching root key's subject key identifier. |
| Name constraints | Absent: constraints belong to the intermediates. |
| Anything else | Absent: no CRL distribution point, no authority information access. |

The extensions stand in this order: basic constraints, key usage, subject key identifier, authority key identifier. It is not built between a test root and a root that is none ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md), rule 26), nor between two roots with one name or one key.

A client that trusts only the old root key can build a path from an intermediate that the new root key issued: intermediate, then this certificate, then the old root key. A client that has the new CA bundle needs it not at all.

### The OpenPGP certification

`vouches/openpgp-<new>-by-<signer>.pgp`, binary: the new primary's public key packet, then for each certified user ID the user ID, the new primary's newest self-certification of it, and the certification (RFC 9580, section 5.2.1.4, type `0x10`) made by the vouching primary over the key and that user ID. The self-certification is there because `gpg --import` leaves out a user ID that has none, and the certification with it. The certification's hashed area holds the signature creation time (the ceremony time), a signature expiration time of 13 calendar months, and the issuer fingerprint; its unhashed area holds the issuer key ID ([the packet rule](/reference/hand-off-contract/#issuer-key-id)). The hash is SHA-384.

It is **not in the keyring package**: that package holds only the primaries' own packets ([record 0009](../decisions/0009-release-keys-and-the-keyring.md), [the keyring page](/reference/keyring-package/#what-the-certificates-hold)). Users of `gpg` or `sq` who trust the old primary can import this file and follow the vouch; users of `gpgv` and apt never read it, and learn of the new root key from the new package, signed by an old key.

### A person's primary

The adopted primary's certification of each new primary is also inside the new public certificate. The adopted primary ends by publishing its "superseded" revocation, made at adoption, not by expiry ([record 0008](../decisions/0008-a-persons-own-key.md), rules 22 and 23). [`ritueel revoke` with `--key-dir`](/reference/cli/#end-the-main-key-that-you-brought-along) does that, and ends a stolen one as `compromised`. Built, and tested with test keys only. Proposed, and not decided: that revocation is made fresh at the retirement instead.

A published primary on a card that is lost, broken or stolen is revoked with `compromised`, and the standby takes over ([the steps](/reference/personal-openpgp/#when-the-published-primary-is-lost)). `revoke` writes the trust set with the revoked certificate still in it; no root list is involved. Built, and proven with test keys only ([rehearsals](../research/rehearsals-on-real-cards-2026-12-27.md)).

A published primary and its standby can be replaced by [a new pair](/reference/personal-openpgp/#a-new-pair-of-main-keys), on two more root cards. The published primary of before certifies both, and binds nothing new after that: new daily keys are bound under the new one. It still revokes the keys of its own lost day-to-day cards. It ends [with the revocation made at its birth](/reference/cli/#end-a-main-key-that-a-new-pair-replaced), under the checks `target-required`, `overlap-open` and `still-needed` above. Its standby may end on any day. One replacement goes on at a time: no new pair is planned while an older primary, other than such a standby, is not ended. Built, and tested on simulated cards only.

## What each state does to the trust files

| Trust file | `active` | `retired` | `revoked` |
|---|---|---|---|
| Root list | Listed. | Not listed. | Not listed. |
| CA bundle | The certificate. | Not in it. | Not in it. |
| Keyring package | The primary and its bindings. | Not in it. | Not in it; its revocation signature is beside it. |
| CRL | One for the root key. | No more. | No more. |
| SSH CA key list | Its break-glass key. | Not listed. | Not listed. |
| `vouches/` | While `replaces` or the overlap holds. | Each vouch by or for the key is taken out. | Each vouch by or for the key is taken out. |

## In `root.json`

`root.json` is written once, by the ceremony that makes the key, and nothing changes it after ([the bundle](/reference/bundle/#rootjson)). A key added by a transition has two more members:

| Member | Meaning |
|---|---|
| `vouched_by` | The label of the root key that vouched. Absent for the keys the first `apply` made. |
| `vouches` | `{ "x509_sha256", "openpgp_sha256" }`: the digests of the two vouch files as first made. A key of a certificate root has `x509_sha256` alone. |

What a key replaces, until when, and when it is retired are in the wanted root file ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rules 3 and 5).

## The root of the year after a transition

The card that signs a yearly ceremony is the **card of the year**: the card whose root key signed longest ago. A root key that has never signed counts as the oldest, and a tie goes to the lowest key label. With two cards this is the alternation of [record 0007](../decisions/0007-changing-and-losing-a-root.md); after a replacement, the new card signs next, so its root key signs its CRL at that ceremony.

## The five transitions

Software to a PIV card, software to AWS KMS, a PIV card to AWS KMS, AWS KMS to a PIV card, and a card or a KMS key replaced by one of the same kind are one change of the wanted root file, with the new key store's own checks ([cards](/reference/cards/#what-is-checked-on-a-card), [the cloud root](/reference/kms-root/#the-checks)). A key store that gives no evidence cannot be the new root key's key store unless it is the `software` store of a test root ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 10, and [record 0002](../decisions/0002-where-a-key-lives.md), rules 7 and 8). The [guides](/guides/) walk through each one.

## Test vectors

Not made yet; the tests of the cross-certificate's builder compare it with OpenSSL instead. The cross-certificate and the certification are to have vectors under `testdata/transitions/v1/`: a valid pair; a cross-certificate that an old-root-only client accepts a chain through; one with a wrong issuer, a wrong subject, a missing authority key identifier and an expired validity; and a certification by a key that is not an active primary ([issue #13](https://github.com/truvity/ritueel/issues/13)).

## Follow-ups

- The commands, the checks and the vectors ([issue #13](https://github.com/truvity/ritueel/issues/13)).
- The lost-card drill that runs `revoke` and adds a root key ([issue #20](https://github.com/truvity/ritueel/issues/20)).

## Standards

| Standard | Used for |
|---|---|
| [RFC 5280](https://datatracker.ietf.org/doc/html/rfc5280) | The cross-certificate: sections 4.1, 4.2.1.1 to 4.2.1.3 and 4.2.1.9, and path building through it. |
| [RFC 7093](https://datatracker.ietf.org/doc/html/rfc7093) | The key identifier. |
| [RFC 9580](https://datatracker.ietf.org/doc/html/rfc9580) | The certification and its subpackets. |
