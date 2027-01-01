---
title: Personal OpenPGP
description: The personal bundle and its ritueel.yaml, what differs from a company bundle, the primary and daily subkey profiles, and the ceremonies of a person's key.
sidebar:
  order: 15
---

*Partly built: `ritueel new --template personal` and the readers of a person's wanted files work, and `ritueel apply` adopts a person's own OpenPGP key, with a plan and a run, a later `ritueel apply` adds subkeys to that key, made elsewhere or on a day-to-day card, makes the encryption key and loads it onto cards (tried on one spare card with a test key), and `close` settles a stopped adoption that left no root file and no trust set, and any stopped ceremony that adds subkeys; the closing of a stopped adoption that left a root file or a trust set standing, a change of the user IDs, publishing and an adoption with a cloud key store are not built. Stage two, two main keys born on root cards, is built and passed a [rehearsal on real cards](../research/rehearsals-on-real-cards-2026-12-27.md) with test keys; no real ceremony has been held. This is the page that [record 0008](../decisions/0008-a-persons-own-key.md) leaves for the details, and that record is `Accepted`. It decides the profile, how long a person's primary lives, the two stages of the key, the day-to-day subkeys and how a subkey is retired. The [hand-off contract](/reference/hand-off-contract/#openpgp-subkey) carries the signing and the authentication capability, with their test vectors. The code is [issue #18](https://github.com/truvity/ritueel/issues/18): stage one and stage two are M3. How to use the result is in [Sign git commits and tags](/guides/openpgp-sign-git/) and [Your own OpenPGP key](/guides/personal-openpgp/).*

There is no key the company issues to staff: every person uses OpenPGP as their own key ([record 0008](../decisions/0008-a-persons-own-key.md)). A person's own OpenPGP key is the same ritual as a service's subkey: a key is made in a key store and bound under a primary. Here the primary is the person's, offline in a key file, and the subkeys are born on the person's cards. ritueel runs it with the engine of the company case, with the X.509 half switched off.

## The bundle

A person's own key has a bundle of its own. A person who also runs a company keeps the personal bundle apart from the company's, and the same pair of root cards may serve both ([record 0003](../decisions/0003-root-cards.md)).

```yaml
version: 1
kind: personal
person:
  name: Ben Example
  address: ben@example.com
policy:
  stores: [openpgp-card, software]
  min_firmware: 5.7.4
  pin_policy: [once, always]
  require_name_constraints: true
  validity_months: 13
```

The other wanted files of the bundle are the root file, one delegation file for each key, and, when the person wants further user IDs, `want/openpgp.yaml`:

```yaml
# want/roots/openpgp.yaml
version: 1
kind: openpgp
encryption: true
# encryption_generation: 2   # raise it for a new encryption key; absent means 1
keys:
  - {label: A, role: adopted, fingerprint: "89abcdef0123456789abcdef0123456789abcdef", valid_until: "2029-11-26"}
```

```yaml
# want/delegations/daily.yaml
version: 1
type: openpgp-subkey
root: openpgp
capability: sign
card: day-ben
```

```yaml
# want/openpgp.yaml
version: 1
user_ids:
  - {name: Ben Example, address: ben@work.example.com}
```

`kind: personal` replaces `name` and `release_address` with `person` (a name of 1 to 64 characters and an address) and is otherwise [the same file](/reference/bundle/#ritueelyaml). `require_name_constraints` is `true` here too. A personal bundle has no X.509 key, so the rule has nothing to check. It is additive: a file without `kind` is a company bundle. The stores are `openpgp-card` and `software`; `piv` is reserved for stage two. The person is the one primary user ID of the key, and `want/openpgp.yaml` holds only further ones. A name may hold letters such as é or ж ([the rule](/reference/bundle/#ritueelyaml)). A delegation is one key: `daily` (`capability: sign`) and `ssh` (`capability: authenticate`) are wanted delegation files under the OpenPGP root, each naming one card in `card` ([a delegation file](/reference/bundle/#a-delegation-file)). A card has a capability once, and a bundle holds at most 16 delegations.

| Part | In a company bundle | In a personal bundle |
|---|---|---|
| Roots | Keys `A` and `B` (two cards), or one cloud key. | One root, of the kind OpenPGP, with no X.509 key. Today it has one key, `A`, the primary; [stage two](#stage-two-primaries-born-on-root-cards) adds two. |
| `root.json` | Has `x509_spki_sha256`. | Has no X.509 member; an adopted key has `adopted`, its fingerprint, its creation time and the digests of its revocations ([the file](/reference/bundle/#rootjson)). |
| Trust files | Root list, CA bundle, CRLs, SSH CA key list, keyring file. | The person's public certificate in the trust set, `<fingerprint>.pgp` and `.asc`, and nothing else until stage two; `check history` judges the set as a whole ([the hash chain](/reference/ceremony-record/#the-hash-chain)). |
| Hand-off check 3 | The primaries equal those on the root list. | They equal the bundle's one primary ([the contract](/reference/hand-off-contract/#what-the-certifier-checks-1)). |
| Target number of root keys | 2 or 1. | 1; `status` raises no `root-set` finding for it. |
| Adding, retiring or revoking a root key | [As the transitions page says](/reference/transitions/). | The same, with the OpenPGP half only: no cross-certificate. |
| The software root | A test root only for a company. | The real primary, in the encrypted file backend ([the software store](/reference/software-store/)). |

## The profiles

The primary is the profile of [the OpenPGP primary](/reference/bundle/#the-openpgp-primary) with two changes: its one user ID is `<name> <address>` of the person, and it is made in the `software` store with the encrypted file backend, whose key file is `A.openpgp.key.age` in the key directory, opened as [record 0002](../decisions/0002-where-a-key-lives.md) says. It is valid 36 months and extended at each use. The wanted root file names an adopted primary only for now ([below](/reference/personal-openpgp/#stage-one-an-adopted-primary)).

The two subkeys are the subkeys of [the contract](/reference/hand-off-contract/#openpgp-subkey): ECDSA P-384, version 4, a back-signature made by the subkey, a binding of about 13 months. The signing subkey (`daily` above) has key flags `0x02`; the authentication subkey (`ssh` above) has `0x20` and serves SSH through `gpg-agent` ([the guide](/guides/openpgp-ssh-authentication/)). One set of signing and authentication subkeys is born on each day-to-day card.

The encryption subkey is the exception: it is X25519, made in software, loaded onto each day-to-day card, and has a wrapped backup in the bundle, so that a lost card does not lose the mail it decrypted ([record 0008](../decisions/0008-a-persons-own-key.md)). The personal ceremony itself makes it and the primary binds it; it is not a capability of the hand-off contract. [The encryption key](#the-encryption-key) says how `apply` makes and loads it. The touch setting of each key is the holder's choice, and [the guide](/guides/personal-openpgp/) says what each choice costs.

## The commands

| Command | Does | Needs a person |
|---|---|---|
| `ritueel new --template personal DIR`, then `ritueel apply --import FILE --key-dir DIR` | `new` is built: it makes the bundle folder and the starter files `ritueel.yaml` (with `kind: personal`), `want/roots/openpgp.yaml` and `want/openpgp.yaml`, and no key. `apply --plan-only --import FILE` makes the plan of the adoption of the key in the root file ([the plan of an adoption](/reference/personal-openpgp/#the-plan-of-an-adoption)). `apply --import FILE --key-dir DIR`, or `apply PLAN --import FILE --key-dir DIR`, runs it: it signs the user IDs again with the new end, makes the revocation signatures ([revocation material](/reference/revocation-material/)), keeps the key in an encrypted key file and writes the new certificate ([running a plan](/reference/personal-openpgp/#running-a-plan)). | Yes |
| A wanted delegation file and a request of the same name, then `ritueel apply --key-dir DIR` | Built: one ceremony adds the subkey of the request, which was made elsewhere, to the adopted key ([adding a subkey](/reference/personal-openpgp/#adding-a-subkey-made-elsewhere)). | Yes |
| A wanted delegation file for a key on a day-to-day card, then `ritueel apply` | Built, [for a delegation with `touch`](/reference/personal-openpgp/#the-plan-of-a-key-that-a-card-makes). One ceremony: the card makes the subkey of the delegation, with its capability, and its back-signature, the primary binds it, and the certificate is rebuilt. One card plugged in is used. With several, ritueel opens none, lists the USB ports and asks for `--card-port PORT` ([record 0008](../decisions/0008-a-persons-own-key.md), rule 18). It writes the request and the proof into `requests/` like any requester, and binds them in the same run. | Yes |
| `encryption: true`, then `ritueel apply --key-dir DIR`, then `ritueel apply` with a card | Built: the first run [makes the encryption key and its backup](#the-encryption-key), the next ones load it onto one card each. | Yes |
| An edit of the wanted user IDs, then `ritueel apply` | Not built. One ceremony: the primary certifies the new user ID, and the old user ID gets a revocation that says it is no longer valid (record 0008, rule 16). The fingerprint and all trust stay. The certificate is rebuilt. Whether it also makes the new user ID primary is open ([issue #18](https://github.com/truvity/ritueel/issues/18)). | Yes |

For a published key on a root card, `ritueel apply` renews the binding when it is due, from 4 months before its end date ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 18), with the root card alone for a key that `ritueel` made ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 19). Under an adopted key with no published one, `ritueel apply --key-dir DIR` does the same with the key file ([a renewal under an adopted key](/reference/ceremony-record/#a-renewal-under-an-adopted-key)). A published primary is extended only when a new subkey needs it, never for its own end alone; an adopted one, whose key file signs, is renewed from 4 months before its own end, also with nothing below it due; `status` warns at 60, 30 and 14 days before a binding or the certification of the standby ends, and says from 4 months before that a renewal is due; it warns at 6 months, 3 months and 30 days before a main key ends, which is built ([the command](/reference/cli/#built-so-far)); the standby key is extended by its own card with `apply --with CARD`, which is built ([the visit](/reference/ceremony-record/#the-visit-of-the-standbys-card)); and the reasons in the wanted root file and `check material` work as for a root. `check restore` is built for the adopted key ([the check](/reference/drill/#the-restore-check)).

### The ceremony of a day-to-day subkey

Built: `ritueel apply`, direct or with a saved plan, runs it. It needs `--key-dir DIR`, and takes `--card-port PORT` when several cards are connected. The run does this in one ceremony, in this order:

A card gets [its set-up](/reference/cards/#setting-up-the-admin-pin) first, in a ceremony of its own. A plan for a card that is not set up holds the set-up only. This ceremony then reads the Admin PIN from the sealed file, and you type only the user PIN.

- **The plan** holds the card's serial and slot, the creation time of the subkey, the validity of the binding and the number of touches. The subkey is a birth, so the binding is a derived signature ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md)).
- **The card.** ritueel opens the one card, before anything is asked or written. It holds the card to the serial of the plan and to the [firmware and PIN tries](/reference/cards/#what-is-checked-on-a-card), and each slot to what the plan says of it.
- **The confirmation.** The person confirms by typing the first eight characters of the plan digest, as always.
- **The passphrase and the PINs.** The primary's key file is opened as [record 0002](../decisions/0002-where-a-key-lives.md) says. The [sealed file of the card](/reference/cards/#setting-up-the-admin-pin) is opened with that passphrase, or else with its own, which is then asked. The user PIN is typed at a terminal, and it and the Admin PIN of the file are verified on the card. Nothing has been written yet. A user PIN of a length that no card takes, or with an unseen character, is not sent: it is then typed again, at most three times. With `--passphrase-fd N` the passphrase comes from `N` and the user PIN still from the terminal, so `N` may not be 0.
- **The birth.** The attempt is written; the card makes each key on its OpenPGP applet, and a line of the journal of births is written before the next one.
- **The attestation.** The card's attestation of the key is read with the maker's command (`80 FB 01 00` on a YubiKey) and checked against the attestation bundle ([cards](/reference/cards/#the-attestation-bundle)). The extensions of the certificate are read and held to the subkey and to the card file, as for [a request from a card](/reference/hand-off-contract/#openpgp-card). The attestation says nothing of a PIN rule, so none is enforced from it. A key whose proof fails signs nothing.
- **The back-signature and the request.** The new key signs its back-signature; with `touch` `on` or `cached`, ritueel says when to touch the card. A touch that is not given in about 15 seconds stops the run at `card-sign`. A signature that nobody touched ended with the status 6600 after 14.5 seconds ([measured 2026-12-25](../research/yubikey-openpgp-touch-and-x25519-load-2026-12-25.md)). The text says so for the status 6600. The status 6982 does not tell a missed touch apart from a PIN no longer held as verified, so for it the text names both. Nothing is retried. The request and the proof are then written into `requests/<name>/`, before the next key signs.
- **The binding.** The primary binds the subkey. The fingerprint is shown first.

  The binding itself is built, and a ceremony that adds [a subkey made elsewhere](/reference/personal-openpgp/#adding-a-subkey-made-elsewhere) uses it. The primary may be RSA-4096, Ed25519 or P-384; the subkey is P-384. The primary signs with its own algorithm and SHA-384, and the subpackets are those of [the contract](/reference/hand-off-contract/#what-comes-back). The subkey ends 13 calendar months after the ceremony. The subkey and its binding are added at the end of the certificate, and every byte before them stays. A certificate of another primary is refused, and so is one that already has the key as a subkey, revoked or not.
- **The end.** ritueel checks the result, writes the certificate, and writes the ceremony record last.

The run also holds to these ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md), rules 10 and 19):

- Each PIN of the day-to-day card has at least two tries left before the ceremony. A rehearsal card counts the same.
- After a stopped run is closed, a saved key with its complete request is bound by the next run. No new key is made, and the proof is checked again.
- A half-made key that a stopped run left on the card is named in the next plan and replaced. The confirmation of the plan is the consent.
- A key in the slot with a fingerprint of its own that no stopped run of this bundle made is refused. After a stopped run that left no line in the journal of births, a key with no fingerprint of its own is destroyed, and the plan says so.
- A key whose finished request stands in `requests/` is never destroyed. When its delegation got another name, the plan is refused with `slot-occupied`: give the delegation the name of the request again.
- After a killed or stopped run, unplug the card: it may stay verified until it loses power. Then run `ritueel close`, and `apply` again.

A refusal before the attempt writes nothing:

| Exit code | Reason | When |
|---|---|---|
| 2 | none | No card is connected, several are and no `--card-port` names one, or the named port has no card. So are `--card-port` with `--plan-only` or with a run that makes no key on a card, standard input that is not a terminal, and `--passphrase-fd 0`. |
| 3 | `card-unknown` | The card has another serial number than the card of the plan. |
| 3 | `firmware-old` | The firmware is below 5.7.4, or below `policy.min_firmware`. |
| 3 | `slot-occupied` | A slot holds something that the plan does not name as a key to destroy. |
| 3 | `touch-fixed` | The touch setting of a slot cannot be changed, or the card does not report it. |
| 4 | `card-held` | Another program holds the card. `gpgconf --kill scdaemon` lets go of it; ritueel does not run that. |
| 4 | `pin-tries-low` | A PIN has fewer than two tries left. |
| 4 | `pin-default` | A factory PIN was typed. It is not sent to the card. |
| 4 | `wrong-pin` | The card refused a PIN. One try is spent, and the PIN is not sent again. |

A new key that fails the check of its attestation stops the run after the attempt, with exit code 1 ([a stop](/reference/personal-openpgp/#a-stop)).

A lost card is answered with a wanted delegation file for a key on a new card, then `ritueel apply`, after the primary has revoked the old subkey (a subkey revocation, type `0x28`, made by the primary at that ceremony). With a [published primary](#stage-two-primaries-born-on-root-cards) in the bundle, `revoke` [makes that revocation](/reference/cli/#revoke-for-a-persons-key). Before the birth of one, no ceremony makes it yet. No pre-made file is needed while the primary that signs it is a file. After the birth of a [published primary](#stage-two-primaries-born-on-root-cards), that primary is a key on a root card and not a file.

### The plan of a key that a card makes

Built: `ritueel apply --plan-only` shows and saves it, and `ritueel apply` runs it, direct or from the saved file ([the ceremony](/reference/personal-openpgp/#the-ceremony-of-a-day-to-day-subkey)).

- A delegation with the member `touch`, not bound yet and with no folder `requests/<name>/`, is a key that the card makes in the ceremony. Without `touch` the delegation is left out until a request stands.
- When the folder `requests/<name>/` stands, the request is bound as [a subkey made elsewhere](/reference/personal-openpgp/#adding-a-subkey-made-elsewhere), also with `touch`. No new key is made.
- The plan needs no card and opens none. It takes the serial from the card file.
- One ceremony makes the keys of one card. Of several cards, the first by name is taken. The delegations of the others are left out, and the reason says to run `apply` again.
- While a published primary is wanted and not born, a delegation may [wait for its birth](#what-waits-for-the-birth).
- The plan lists each [birth](/reference/ceremony-record/#the-plan) with its slot, algorithm, creation time and touch setting, and counts the touches.
- The binding and the back-signature of a new key are derived: they have no digest of their bytes yet.

The words before the confirmation say what happens to each slot. Confirming them is your consent:

| What closed attempts of this bundle left | What the plan says |
|---|---|
| Nothing for this card and slot, or only keys that the certificate holds | The slot must be empty. |
| A key that only the certificate of a closed trust set binds | The slot must be empty, and a run refuses the occupied slot: restore the folder `requests/<name>/` of that key. |
| A line in the journal of births, for a key that was never bound | The attempt, the digest of the key, and that the key is destroyed. |
| A planned birth for this card and slot, with no line, and no later ceremony that made a key there | A key of that attempt may be in the slot. A key there with no fingerprint of its own is destroyed. |

A key that was loaded from elsewhere into the signing or authentication slot is never destroyed, whatever the plan says: ritueel loads no key there. A run refuses it with `slot-occupied`.

A certificate with no room for the new subkeys is refused with `binding-refused`, before any card is opened.

## Stage one: an adopted primary

A person who already has a primary, with years of certifications, may adopt it as it is, as a software key in a key file ([record 0008](../decisions/0008-a-persons-own-key.md)). This is one of the two stated exceptions to "nothing is imported" ([record 0002](../decisions/0002-where-a-key-lives.md), rule 2).

- The key is marked `adopted` in its `root.json` ([the bundle](/reference/bundle/#rootjson)).
- It may be RSA-4096, Ed25519 or P-384 and without expiry on arrival, so it may lie outside the profile above until it is replaced.
- It gets an expiry at adoption, and is replaced within three years of adoption, or moved to stage two.

The wanted root file names it with its fingerprint and the day it expires, `valid_until`, which is at most 36 months ahead. The adoption is built as a plan and a run ([issue #18](https://github.com/truvity/ritueel/issues/18)). A later ceremony that adds a subkey is built too, for a subkey made elsewhere or on a card. Stage two is not.

## Stage two: primaries born on root cards

Decided in [record 0008](../decisions/0008-a-persons-own-key.md), rules 19 to 24. Built, and [rehearsed on real cards](../research/rehearsals-on-real-cards-2026-12-27.md) with test keys: the birth, the daily keys under the published primary, the [takeover](#when-the-published-primary-is-lost) and [a new standby](#a-new-standby). The [end of the adopted primary](/reference/cli/#end-the-main-key-that-you-brought-along) is built, and tested with test keys only. [Main keys on root cards](/guides/main-keys-on-cards/) walks through it. Each new primary is born in the personal bundle's row of its root card ([record 0003](../decisions/0003-root-cards.md)). The standby is the answer to a card that has no backup. In this order:

1. One ceremony births two new primaries on two root cards: one to publish and its standby. The adopted primary certifies both, and the published one certifies the standby.
2. New daily keys are made under the published primary, on new day-to-day cards, and a new encryption key with them. The old cards are kept and never wiped: old mail is read with them, or with the old key.
3. After six months of overlap, and once each capability is bound under the published primary, the adopted primary publishes its "superseded" revocation. `ritueel revoke KEY --reason superseded --key-dir DIR` writes it into the next trust set, and `ritueel keys publish` sends it. ritueel does neither by itself.

The run of the first step needs both root cards and no other card. Before it writes the attempt, it waits for them. It names the card that is missing or that takes no part, and asks for the change three times at most. Then it refuses with `card-unknown`, or with `card-held` when another program holds a card. Also before the attempt, it proves the management key of each card with one touch, which the plan counts. A touch that is missed there ends the run with no attempt, no change on a card and nothing to close. A touch that is missed after the attempt stops the birth. [A new standby](#a-new-standby) goes the same way, with one touch before the attempt, on the new card.

The trust set then holds the certificate of each primary and the vouch files. The first step runs on the workstation, once, as an exception to the rule that a key that can be copied is used only in the offline system. No real root card is used before a rehearsal with two rehearsal cards has passed.

### With no earlier key

[Record 0027](../decisions/0027-a-first-gpg-key-starts-on-cards.md) decides the birth for a person who has no OpenPGP key: two new primaries on two root cards, one published and one standby, with no adopted key and no overlap. The published key certifies the standby. Built, and tested on simulated cards only: no run on a real card has been made.

`ritueel new --template personal --no-earlier-key DIR` makes the starter files. The order is: the adoption of each root card, the birth of both keys, then the daily keys and the encryption key. [The guide](/guides/main-keys-on-cards/#with-no-key-before) walks through it.

The published key says `replaces: none` in the root file, and the plan, the record and the `root.json` of that key say `no_earlier_key`. ritueel never takes a missing adopted key for this statement: a bundle that does not say it is refused, as before.

- No run opens a key file, so none needs `--key-dir`. `--import` is a usage error.
- These three files have [version 2](/reference/ceremony-record/#versions-and-compatibility). The plan of a later standby has it too, because it also says `no_earlier_key`. Version 0.2.0 refuses the history of such a bundle and changes nothing.
- `check history` refuses the statement when any record of the history adopted a key.
- After the birth, the daily keys, the renewals, `revoke`, the takeover and a new standby are as below, without what is said about the adopted primary. After a takeover, the new published key says `replaces: none` too.
- An OpenPGP key that you find later cannot be adopted into such a bundle.

### What waits for the birth

You can write all wanted files at the start: the root cards, the two new primaries, the new day-to-day cards with their delegations, and `encryption: true`. Then run `ritueel apply` until it says `nothing to apply`. No file changes between the runs.

While the published primary is wanted and not born, `apply` does this:

| What is wanted | Before the birth |
|---|---|
| A root card to adopt | Done now. |
| A key on a day-to-day card, the set-up of the card, a load on it | Waits, unless the card belongs to the adopted primary. |
| An encryption key | Waits. One exception: a make under the adopted primary that stopped with its backup written is finished under that primary, because no other key can finish it. |
| A request that stands | Bound by the adopted primary, for which it was made. |
| The revocation of a lost old card | Possible at any time, with [`revoke --card`](/reference/cli/#revoke-for-a-persons-key). |

A day-to-day card belongs to the adopted primary in two cases. A ceremony bound a subkey for it or loaded an encryption key on it, a stopped ceremony included. Or a request stands for a subkey on it. A card that is only set up belongs to no primary yet, so what is wanted on it waits. No wanted file says for which primary a new card is. To make a key under the adopted primary on a new card first, add the new primaries to the root file after that.

`apply` names each thing that waits, and the new primary that it waits for. An encryption key of the adopted primary is not the one of the new primary: when `encryption_generation` is not above it, `apply` says which number to write.

After the birth the order is: the set-up of a day-to-day card, the keys of that card, then the next card by name. After all cards the encryption key is made once, and then it is loaded on each card.

### Daily keys under the published primary

Built. These are [record 0008](../decisions/0008-a-persons-own-key.md), rules 25 to 30, for the time after the birth:

| Subject | Rule |
|---|---|
| Who binds | Only the published primary binds daily keys. The adopted primary's certificate does not change until that primary ends, with two exceptions. The adopted primary revokes the subkeys of a lost old card, and [old subkeys that you name](/reference/cli/#add-and-end-day-to-day-keys-that-you-name). An old subkey that only a server has can be added; that signs nothing. The same holds for a published primary that [a new pair](#a-new-pair-of-main-keys) replaced, which signs on its root card. |
| Old cards | ritueel writes nothing to them: no set-up, no new key, no load ([cards](/reference/cards/#the-cards-of-a-person-after-the-birth)). |
| New cards | Their delegations have new names. A request made for the adopted primary is not used again ([the wanted files](/reference/bundle/#the-wanted-files-during-the-overlap)). |
| Encryption key | It is a new one. You raise `encryption_generation`. A backup made under an earlier primary is never finished or loaded. |
| Trust set | A new binding adds to the published primary's certificate only. Every other file is copied unchanged. |
| End of the primary | The published primary is extended only when a new subkey needs it, in [the ceremony that binds it](#adding-a-subkey-made-elsewhere) or renews it. |

### When the published primary is lost

The command `revoke` and the steps after it are built. [A lost root card](../guides/lost-root-card.md#a-persons-main-key) walks through them. The standby takes over ([record 0008](../decisions/0008-a-persons-own-key.md), rules 31 to 35). Use it when the published primary's card is lost, broken or stolen. The reason is always `compromised` ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 13).

The revocation file of the birth carries the birth date, so `superseded` does not hold. `gpg` 2.4.9 treats both reasons alike. `sqv` 1.5.0 accepted later signatures again under `superseded`, after a newer self-signature of the key ([measured 2026-12-26](../research/revocation-made-ahead-2026-12-26.md)).

1. Fetch the `compromised` revocation file of the published primary from one of its two places.
2. If a ceremony attempt is open, [close](/reference/cli/#commands) it.
3. Run [`ritueel revoke`](/reference/cli/#revoke-for-a-persons-key) with that file. It needs no card. The standby is now the published primary.
4. Publish the revoked certificate and the new published certificate, with [`ritueel keys publish`](/reference/cli/#publish) or by hand.
5. In the root file, remove the revoked key. Give the standby the role `published`, with `replaces` and the same `overlap_until`, or with `replaces: none` alone for a person who had no key before. With `encryption: true`, raise `encryption_generation` in the same edit.
6. Add a card file for a new day-to-day card, and delegations with new names. Then run `ritueel apply` until the keys are made and loaded.

The revoked certificate and every vouch file stay in every later trust set. A revoked primary ends every subkey under it, for programs that read the revocation. So nothing is bound under the new published primary until step 6. During the overlap, the old cards of the adopted primary still work.

#### A new standby

A takeover makes no new standby, and `status` says that one is due. One ceremony births it on a root card, on your workstation. The published primary certifies it. The adopted primary certifies it too, while it is not revoked. Its revocation files are made and kept as at the first birth.

A standby that is not revoked is never replaced alone; [a new pair](#a-new-pair-of-main-keys) replaces both. If the standby's card is lost, revoke the standby first. Then the same ceremony makes a new one.

To ask for one, add a key of the role `standby` to the root file, with a label that no key of this bundle has had. Give it an adopted root card that has held no key of this bundle. A card that has held a main key never takes the new one. A revoked standby may stay listed until then, or be taken out. The file holds one standby, so the new entry replaces a revoked one. `ritueel apply --plan-only` then shows the plan: the new key, the card that certifies it, every signature and touch, and the files. It plans after the daily keys that are due. It plans nothing when the published primary ends before its certification of the new standby would, 13 months on. It plans nothing either when the adopted primary has ended and is not revoked. Extending a primary is not built. Until then, take the new entry out of the root file.

`ritueel apply --revocation-dir DIR --key-dir DIR` runs it, at a terminal, with the new card and the card of the published primary connected. It asks for both PINs before the attempt, and for the passphrase of the adopted key file while that key is not revoked. Once that key is revoked, `--key-dir` is not needed. After a stopped birth, `ritueel close` settles it. The next birth can take the same label, unless files of the stopped one stand under `roots/<label>/`.

### A new pair of main keys

Built for a person's keys on cards, and tested on simulated cards only: no run on a real card has been made. It is not built for a [key for software](/reference/bundle/#a-key-for-software), and not in `ritueel app`. [The guide](/guides/main-keys-on-cards/#replace-both-main-keys) walks through it.

One ceremony births two new primaries on two more root cards, in the same bundle: one to publish and its standby. The published primary of before takes the part that the adopted one has in the first birth. On its own root card it certifies both new primaries, and the new published one certifies its standby. In the examples `B` is the published primary of before, `C` its standby, and `D` and `E` are the pair.

| Subject | Rule |
|---|---|
| The wanted file | The entry of `D` has the role `published`, `replaces: B` and `overlap_until`. That of `E` has the role `standby`. The entries of an ended adopted key and of `C` are taken out. The entry of `B` may stay: the file then holds two entries of the role `published`, and `D` names the other in `replaces`. Only that entry may have `retire_on` and `retire_reason` among the two. |
| When nothing is planned | While an adopted primary, or an earlier published one, is not ended. When `B` is revoked. When `B`, or a day-to-day key that it binds, ends before the overlap does. `apply` then says what stands in the way. In the last case it plans [the renewal](/reference/ceremony-record/#a-renewal) first, when a renewal reaches the day, which is at most 13 months ahead. |
| The cards | The root cards of `B`, `D` and `E`, all plugged in at the same time, and no other YubiKey. A card that held a main key of this bundle never takes a new one. |
| The signatures | For each new primary its certificate and its two revocations; one by `D` for `E`; then one by `B` for each of them. Nothing else on the card of `B` changes, and no key file is opened. |
| Which primary is published | `D`, from the birth on, also while `B` is not revoked. ritueel reads it from the vouches: `D` is vouched for by `B`, and it vouched for a standby that `B` vouched for too. At most one pair follows a primary. |
| During the overlap | New daily keys are bound under `D` only, and `B` binds nothing new. `B` still revokes the keys of its old day-to-day cards. When `D` is revoked, `E` takes over. A standby made later is certified by the published primary alone. |
| `C` | It stays the standby of `B` and never becomes the published primary. `status` asks for its end after `B` ended. It may end on any day. |
| The end of `B` | `ritueel revoke B --reason superseded --material FILE`, once its day is over and `D` has a live key to sign, to authenticate and to encrypt ([the conditions](/reference/cli/#end-a-main-key-that-a-new-pair-replaced)). `compromised` works on any day. |
| `D` and `E` both lost | No primary can bind anything. The old key is not taken back; start a new bundle. `B` then ends as `compromised` only, on any day. |
| What is published | `B` and `D` during the overlap. No standby: [`ritueel keys publish`](/reference/cli/#publish) sends `C` or `E` only when `--key` names it, and `E` like any other key once it takes over. |

The plan and the ceremony record of this birth have [version 2](/reference/ceremony-record/#versions-and-compatibility). `main_key_birth` of the plan has two `keys`, `certifier` with the facts of `B`, and `overlap_until`. It has neither `adopted` nor `no_earlier_key`. The record has the `overlap_until` of the plan. Versions 0.1.0 and 0.2.0 refuse the history of such a bundle and change nothing.

A birth that stopped is [closed](/reference/cli/#commands), and the next one makes both keys again. Up to four primaries stand in one trust set from then on, and their certificates stay there after their end.

### A test key

`ritueel new --template personal --test-root` makes a bundle whose key is a test key: the root file holds `test: true`. It is for rehearsals of the ceremonies, with a throw-away key and rehearsal cards.

- The mark is set at birth. The adoption records it in the plan, the ceremony record and `root.json`. A later `apply` whose root file says otherwise is refused (`test-mark-changed`).
- The plan says in words that this is a test key, before the confirmation. `status` says it too.
- A delegation of a test key names a card of the kind `rehearsal` and no other. A key that is no test key never uses one.
- The key file keeps its passphrase, as for any adopted key.
- The next steps after a ceremony tell you to use a throw-away `gpg` home, and do not offer publishing.

The certificate says that it is a test key too. The name in every user ID of it ends ` (TEST ONLY)`, as in `Example Person (TEST ONLY) <person@example.org>`. This is what `gpg` writes for the comment `TEST ONLY`. You write the name with that end in `ritueel.yaml` and in `want/openpgp.yaml`.

The rule holds both ways, and `apply` refuses with `test-mark-user-id` before it asks or writes anything:

- A test key with a user ID that lacks the mark is refused, also when that user ID is revoked or the wanted files retire it. So a real key cannot become a test key.
- A key that is no test key, with a user ID that says "test only" in any spelling, is refused, also when that user ID is retired. A throw-away key never enters a real bundle.

A later `apply` holds the user IDs of the wanted files to the same rule. The plan of a test key does not ask for the offline system: a test of it may run on your workstation.

### The plan of an adoption

The person exports the secret key from their own OpenPGP program as a file, and runs `ritueel apply --plan-only --import FILE` on the personal bundle. The file must lie outside the bundle and outside the work tree of a repository that holds it. The plan reads the public facts of the file only: it opens no secret and asks for no passphrase. It keeps the SHA-256 of the file, and neither its name nor its place. The key must be a version 4 primary, RSA-4096, EdDSA on Ed25519 or ECDSA on P-384, and the file must hold its secret.

The plan, shown in words and written to `history/<ceremony>/plan.json`, holds:

- the facts of the key: fingerprint, algorithm, creation time, whether the secret is protected by a passphrase, how the key ends today, and its new end, which is `valid_until` at 00:00 UTC;
- each user ID and what happens to it: kept and signed again, new, or retired. The person of `ritueel.yaml` is the one primary user ID. A user ID that the wanted files do not name is kept;
- every signature, with the digest of the bytes it signs: a new self-signature for each user ID that stays or is new, and for the direct-key signature when the key has one, each with the new end; a revocation that says "no longer valid" for each retired user ID; and a revocation of the whole key for each reason, `compromised` and `superseded` always and the others that `revocation_reasons` of the root file lists;
- the subkeys, which are shown and not changed;
- what is left out of the certificate that ritueel keeps, such as certifications that other people made, and what the adoption does not do;
- the files a run writes, and the wanted files the plan used.

Delegation files, the encryption subkey and requests are left out, each with its reason. A key that cannot be adopted is refused with exit code 3 and one of these reasons, and nothing is written:

| Reason | When |
|---|---|
| `import-in-bundle` | The file lies inside the bundle or inside the work tree of a repository that holds it. |
| `import-refused` | The file is not one transferable key that ritueel takes: it is longer than 8 MiB, or has a version, an algorithm or a count of packets, user IDs or subkeys that is not taken. The text says which. |
| `primary-no-secret` | The file does not hold the secret of the primary, for example a public key, or a key whose secret is on a card. |
| `import-key-differs` | The key in the file is not the `fingerprint` of the root file. |
| `key-revoked` | A revocation by the key itself revokes it. |
| `revocation-unread` | A revocation of the key, of a user ID or of a subkey was made by another key or cannot be read, so the key may be revoked although its certificate does not show it. |
| `uncounted-newer` | A signature claims to be the key's own and ritueel cannot count it, and it is not older than the newest signature that ritueel counted. |
| `time-before-key` | The clock is not after the newest signature that counts in the key, or is before the key was made. |
| `expiry-bound` | `valid_until` is not after the time of the plan, or is more than 36 months after it. |
| `user-id-text` | A wanted user ID has a text that is refused. |
| `user-id-existing` | A live user ID of the key cannot be signed again, because it is not UTF-8 or holds a control or format character, and the wanted files do not retire it. |
| `user-id-not-live` | A user ID to retire is not on the key, or is revoked already; or a wanted user ID is on the key and revoked already. |
| `no-live-user-id` | No user ID of the key would stay live, so a new user ID has none to take its key flags and preferences from. |
| `template-ambiguous` | The new primary user ID would take its key flags and preferences from one of the live user IDs, and they do not agree. |
| `user-id-local` | A live user ID, or the direct-key signature, is marked as not exportable, and a new signature would publish it. |
| `adoption-limit` | The key would have more than 32 user IDs, a user ID is longer than 2048 bytes, or the new certificate would pass a limit of the reader. |
| `adoption-refused` | Any other refusal of the planning of the signatures. The text says why. |

A wanted file that fails its check, a file that cannot be read, a bundle that is not open to an adoption, and an open attempt are refused as they are for any `apply` ([the commands](/reference/cli/#built-so-far)).

### Running a plan

`ritueel apply --import FILE --key-dir DIR` makes the plan, shows it and runs it; `ritueel apply PLAN --import FILE --key-dir DIR` runs a saved plan. `FILE` is the same exported file that the plan was made from. `DIR` is an existing folder outside the bundle that holds no key file, revocation file or removal authorisation: use an empty one. Everything that can fail harmlessly happens before anything is written, in this order:

1. The bundle must hold no completed adoption and no open attempt: no ceremony record, or closing records only. No file may stand under `roots/` or `trust/` that no record lists; an empty folder `roots/<label>/` may. A saved plan must come from this copy of ritueel, be at most 24 hours old, and not be dated after the clock, and the key must not have ended by the clock.
2. The plan is held to the exported file by its SHA-256, and to the wanted files by their copies and by the files as they are now. The plan is then made again from them by the same code, and a plan that says anything else is refused.
3. The plan in words and its digest are shown, and the confirmation is taken: the first eight characters typed at a terminal, or the whole digest with `--confirm`. A wrong or missing confirmation is exit code 5.
4. The passphrases are taken. The passphrase of the exported file is asked when the file is protected, and tried against the file. Then the new passphrase of the key file, of at least 15 characters. At a terminal each is typed with the echo off, with three tries for each, and the new one twice. With `--passphrase-fd N` both come as two lines, read once ([the flag](/reference/cli/#flags-every-ceremony-shares)), and a wrong one ends the run at once.

Then the run writes, in this order: the plan folder `history/<ceremony>/` (for a direct run, now), and in it the attempt and the two journals; the signatures, each followed by a line in the journal of signatures; the transcript; `roots/<label>/root.json` and the trust set `trust/1-<8 characters>/`; and last the ceremony record. In the key directory it writes the encrypted key file `<label>.openpgp.key.age` and one encrypted revocation file, `<label>.revocation.<reason>.pgp.age`, for each reason of the plan. The key file holds the secret of the primary and nothing of a subkey. ritueel reads the revocation files and the key file back (it opens the key file and signs once) before it writes the record, and checks the history of the bundle after it. It never changes the exported file, and nothing is published.

| Exit code | Reason | When |
|---|---|---|
| 3 | `export-changed` | `FILE` is not the file the plan was made from. |
| 3 | `wanted-changed` | A wanted file is not the copy the plan lists, or the bundle no longer asks for the adoption. |
| 3 | `plan-differs` | The saved plan says something other than the adoption that the file and the wanted files give. |
| 3 | `plan-too-old` | The plan is more than 24 hours old. Make it again; it holds no secret. |
| 3 | `expiry-passed` | The clock is at or after the new end of the key. |
| 3 | `files-stand` | A file stands under `roots/` or `trust/` that no record lists, in a bundle with no completed adoption. |
| 3 | `ceremony-kind` | The bundle holds a ceremony record that is not the adoption of a key or a change of that key. |
| 3 | `key-state` | The bundle holds a completed adoption, and the files of its key are not what the record says. |
| 1 | (not built) | The bundle holds a completed adoption, and the wanted files ask for nothing else than a change of the key itself: its user IDs, a later end, or the reasons of its revocations. Nothing is written. Adding a subkey is [below](/reference/personal-openpgp/#adding-a-subkey-made-elsewhere), and a renewal that is due goes first. |
| 3 | `plan-stale`, `plan-version`, `plan-used`, `clock-behind` | As for any saved plan ([the ceremony files](/reference/ceremony-record/#the-plan-digest-and-the-confirmation)). |
| 4 | `key-dir`, `key-exists` | The key directory is missing, is not a folder, or lies in the bundle or its work tree (`key-dir`); or it was used already: it holds a key file, a revocation file, or a removal authorisation (`key-exists`). |
| 4 | `wrong-passphrase` | The passphrase did not open the exported file, or the file is damaged. A terminal allows three tries; a descriptor one. |
| 4 | `passphrase-refused` | The new passphrase was refused after the last try: the two entries differ, or it breaks the rules of a passphrase. |

After a completed adoption the run prints the next steps ([After a ceremony](/guides/after-a-ceremony/#what-ritueel-prints)). A usage error (exit code 2) is a plan that has no `--import`, a plan that adopts no key with `--import`, a run with no `--key-dir`, `--passphrase-fd` that is not a descriptor of a pipe or a private file, descriptor 0 without `--confirm`, and a run with no `--passphrase-fd` whose standard input is not a terminal.

### A stop

A fault after the attempt was written is a stop, with exit code 1. The text names the step, says what stands in the bundle and in the key directory, and says that the exported file was not touched and that ritueel deleted nothing. The bundle keeps an open attempt, and `apply` refuses it from then on, until `ritueel close CEREMONY --reason "<why>"` settles the attempt ([the command](/reference/cli/#built-so-far)); the text of the stop names `close` only where it will not refuse, and after a stop that may have left a root file or a trust set standing it says that `close` refuses the attempt if one stands; the same plan is never run again. After the close, when nothing else stands in the way, run `ritueel apply --plan-only --import FILE` and `ritueel apply` again in this bundle, with a fresh key directory. The text of `close` says what stands in the way, if anything: another open attempt, a completed adoption, a record of another kind, or a file under `roots/` or `trust/` that no record lists. The new run makes a new plan, which names the closing record in `last_record_sha256`. Only where a root file or a trust set stands from the stopped run, which `close` refuses, is a new bundle the way on. The old key directory is refused for the new adoption (`key-exists`) and is never the copy for the restore check. A key file left in it is an encrypted copy of the key under the passphrase chosen then, and the revocation files left there are revocation signatures that no finished ceremony records; what to do with them is for the person to decide. A stop after the record was written says so, and tells the person to run `ritueel check history` before the bundle is used.

### Adding a subkey made elsewhere

After a completed adoption the bundle is open for later ceremonies. They add signing and authentication subkeys. This part is about a subkey whose private key was made elsewhere: ritueel sees the public part and the back-signature, never the private key. A subkey that a card makes in the ceremony is [above](/reference/personal-openpgp/#the-ceremony-of-a-day-to-day-subkey).

The person writes the wanted files and puts the request beside them:

```text
want/cards/day-ben.yaml              the card that the delegation names
want/delegations/daily.yaml          type openpgp-subkey, the root, the capability, the card
requests/daily/daily.proof.json      the proof file of the hand-off contract
requests/daily/daily.subkey.pgp      the public subkey and its back-signature
```

The request has the name of its delegation, and nothing else joins the two. The request is held to all the checks of [the contract](/reference/hand-off-contract/#what-the-certifier-checks-1), with the adopted key as the one primary. `policy.stores` must list the store of the request, `openpgp-card` or `software`:

- **`openpgp-card`** (decided on 2026-12-25). The evidence is checked against the maker certificates that the program carries. The card must have made the key itself, its fingerprint and creation time must be those of the subkey, the firmware must be 5.7.4 or newer and not older than `policy.min_firmware`, and the serial number must be that of the card file that the delegation names. A key on any other card, however genuine, is refused with `policy`, and the message prints no serial number. The plan shows the firmware and the touch setting, and lists the card file among the wanted files. When the delegation has the member `touch`, the setting is held to it, and another one is refused with `policy`. Without the member the setting is shown only, and the plan says which of the two it was. The attested setting is the one at the time of the attestation, and a setting that is not fixed can be changed later.
- **`software`.** The delegation still names a card: the plan says that the private key is in a file and that nothing proves it is on that card. Such a key shows no touch, so a delegation with `touch` refuses it with `policy`.

`ritueel apply --plan-only` makes the plan, `ritueel apply --key-dir DIR` makes it and runs it, and `ritueel apply PLAN --key-dir DIR` runs a saved plan. One ceremony adds the subkeys of every request that is ready. The plan shows the fingerprint of each subkey, to compare with what its maker shows. It names the trust set that it follows, the digest of the exact bytes of each signature, and what it leaves out:

- a delegation that has no request and no `touch`, or whose subkey an earlier ceremony bound: its replacement is not built, and its renewal is a ceremony of its own ([what a renewal is due](/reference/ceremony-record/#what-a-renewal-is-due));
- a request that has no delegation of its name, or that an earlier ceremony answered;
- the encryption key, which is [made after the subkeys](#the-encryption-key), and a change of the key itself.

When nothing is left to do, `apply` says `nothing to apply` and exits 0.

A run checks the state of the bundle first. Then it holds the wanted files and the requests to the plan, and makes the plan again. It looks for the key file in the key directory, shows the plan and takes the confirmation. Last it asks for the one passphrase of the key file. Everything up to here leaves nothing behind, a wrong passphrase included. Then it writes the plan folder of a direct run, the attempt and the journal; makes the signatures; writes the transcript and the trust set `trust/<n>-<8 characters>/`, with the certificate in its two forms; and writes the ceremony record last. Every packet of the certificate before it stays as it was, and in its order; the new packets stand beside them. A subkey ends 13 calendar months after the ceremony. `roots/` is not changed, and the key directory is only read, so its copies stay good.

**Keep the request files.** The ceremony record holds the digests of the two files of each request that it bound ([the ceremony record](/reference/ceremony-record/#the-record)). Before it is written, the files are read again, and a changed one stops the run. After that, `check history` reports a changed file as `file-digest` and a missing one as `file-missing`. For a key that a card made, these files are the only kept evidence that the card made it.

**A lost or changed request file.** Every later `apply` and `close` then stops, and `status` reports the history as critical and shows no state. The only way on is to put the same bytes back from a copy of the bundle, for example from its git repository. For a key that a card made, the files cannot be made again.

**The end of the primary.** A primary that has ended, or that ends before a new subkey would, is extended first, in the same ceremony. The key signs each of its live user IDs again with the new end, and its direct-key signature when it has one. Then it binds the subkeys. The plan shows the old end and the new end, and lists those signatures before the bindings. The user IDs, the preferences and the revocations of the key do not change. A primary that lasts as long as the new subkeys keeps its end, and so does one with no end.

For a published key on a root card the same holds, in the same ceremony, for a new subkey that a card makes, for one made elsewhere and for a new encryption key. The new end is the whole day 36 months after the ceremony, as at [a renewal](/reference/ceremony-record/#a-renewal); the root file holds no end of a published key. The root card signs the key itself again first, with one touch for each of those signatures, and then signs for the new subkeys. This is also how the former standby gets an end after a takeover, and how a published key that has ended comes back. The rest of this section is about an adopted key.

The new end is `valid_until` of the root file, when that day covers the new subkeys. It is at most 36 months ahead (`expiry-bound`). When `valid_until` is too early, the new end is the first day that covers them, which is the shortest extension. The plan then leaves out `<root>/key`, because the key ends after `valid_until`; write the new end into the root file. A later `valid_until` with no subkey to add is a change of the key itself, which is not built before the end of the key is near: from 4 months before that end [a renewal](/reference/ceremony-record/#a-renewal-under-an-adopted-key) gives the key the later day, with no subkey to add. After the adoption, a `valid_until` that has passed is no fault of the root file.

| Exit code | Reason | When |
|---|---|---|
| 3 | `request-refused` | The request is not whole, or a check of the contract refuses it. The code of the contract follows in `reasons`. |
| 3 | `binding-refused` | The certificate has the key already, two requests are for one subkey, or the certificate has no room for it. |
| 3 | `key-revoked` | The adopted key is revoked. |
| 3 | `test-mark-changed` | The root file says `test: true` and the adopted key is no test key, or the other way round. |
| 3 | `test-mark-user-id` | A user ID of a test key lacks ` (TEST ONLY)` at the end of its name, or a user ID of any other key says "test only". A revoked and a retired user ID count too. |
| 3 | `expiry-bound` | The key must be extended, and `valid_until` is more than 36 months ahead. |
| 3 | `extension-refused` | The key must be extended, and its new self-signatures cannot be planned. The text says why. |
| 3 | `time-before-key` | The clock is not after the newest signature of the key. |
| 3 | `wanted-changed` | A wanted file is not the copy that the plan lists, or the bundle no longer asks for this change. |
| 3 | `plan-stale` | The end of the history, the trust set, the certificate or a request file is not the one that the plan was made from. |
| 3 | `plan-differs` | The saved plan says something other than what this program makes from the bundle. |
| 3 | `plan-too-old` | The plan is more than 24 hours old. |
| 3 | `plan-version`, `plan-used`, `clock-behind` | As for any saved plan ([the ceremony files](/reference/ceremony-record/#the-plan-digest-and-the-confirmation)). |
| 4 | `key-dir`, `key-file` | The key directory is missing, is not a folder or lies in the bundle or its work tree (`key-dir`); or it does not hold the key file of the adopted key, or that file is not usable (`key-file`). |
| 4 | `wrong-passphrase` | The passphrase did not open the key file or the sealed file of the card, or that file is damaged. A terminal allows three tries for each file; a descriptor gives one passphrase. |

A stop after the attempt was written has exit code 1 and leaves an open attempt, which `apply` refuses (`unfinished-ceremony`). `ritueel close CEREMONY --reason "<why>"` settles it wherever the run stopped. A trust set that stands is listed in the closing record and is closed: it is not trust, and its number is not used again ([the hash chain](/reference/ceremony-record/#the-hash-chain)). Then run `ritueel apply` again, in the same bundle and with the same key directory. The stopped run may have made a binding that no finished ceremony records. It is a public signature by the key over the same subkey, and the journal shows it.

### Changes made in another program

This is about [a renewal by the key file](/reference/ceremony-record/#a-renewal-under-an-adopted-key) that signs the primary itself again. Its plan says: ritueel does not know changes that you made to this key in another program since you brought it in, such as a later end or a revoked name. This signature is newer and replaces them. ritueel signs from the certificate in the bundle. If you changed the key elsewhere, compare the two before you publish.

## The encryption key

Built, and tried on one spare card with a test key ([measured 2026-12-25](../research/encryption-key-on-a-card-2026-12-25.md)). A decryption with a real touch worked in a [rehearsal](../research/rehearsals-on-real-cards-2026-12-27.md) through a test program; GnuPG with a touch is not tried. The key is X25519, made in software, and it can be copied ([record 0008](../decisions/0008-a-persons-own-key.md), rule 10). It takes two runs of `apply`, the **make** and the **load**. The make needs the main key and no card. The load needs a card and no main key.

`encryption: true` in the root file asks for the key. `apply` plans, one ceremony each and in this order: a card set-up that is due, a signing or authentication subkey that is due, the make, then the load of the first due card by name. Run `apply` again after each one. While a published primary is wanted and not born, the make [waits for its birth](#what-waits-for-the-birth).

### The make

A make is due when there is no current key, or `encryption_generation` in the root file is above the generation of the current key. It takes `--key-dir DIR` and opens no card. It refuses `--passphrase-fd`, and it needs a terminal.

The run asks for the passphrase of the key file, and then for **a passphrase of its own** for the backup, twice. That passphrase may not be the one of your key file. The run makes the key, binds it with the primary and writes [the backup](/reference/bundle/#the-backup-of-an-encryption-key). It opens the backup with the passphrase before anything public is written. No recovery key is printed on paper, so write the passphrase down apart from the bundle.

The new subkey ends about 13 months after the run. `apply` renews it from 4 months before that end, and also after it ([what a renewal is due](/reference/ceremony-record/#what-a-renewal-is-due)). After the end and before the renewal nobody can encrypt to the key, and no card is loaded with it (`key-expired`).

| Exit code | Reason | When |
|---|---|---|
| 1 | none | `encryption_generation` is lower than that of a key that the history holds. |
| 3 | `encryption-keys-full` | The history holds 64 encryption keys. |
| 3 | `backup-too-large` | The key would not fit in a backup file. |
| 3 | `backup-missing`, `backup-wrong` | The backup of a stopped make, which this run finishes, is missing or is not that file. |
| 4 | `passphrase-refused` | No passphrase for the new backup was accepted in three tries. |
| 4 | `wrong-passphrase` | The passphrase did not open the backup of a stopped make. |

**After a stop**, run `ritueel close CEREMONY --reason "<why>"`, then `apply`. A backup that was written is kept, and the next run finishes it with its passphrase: the same key, with a new binding. If that passphrase is lost, raise `encryption_generation`. No card has that key yet.

### The load

A card is due as [the cards page](/reference/cards/#loading-the-encryption-key) says. The run takes no `--key-dir` and no `--passphrase-fd`, and it needs a terminal. It takes `--card-port PORT` when several cards are connected.

It checks the card with reads only, shows what the card holds, and takes the confirmation. Then it asks for the passphrase of the backup. It tries that passphrase on the other files too, and asks for one only when it does not open that file. Then it sends the Admin PIN of the sealed file once, sets the touch setting, loads the key and reads it back. The record lists no file.

**Every card gets the newest key.** No setting pins a card to an older one. After the birth of a published primary, an [old card](#daily-keys-under-the-published-primary) is the exception.

| Exit code | Reason | When |
|---|---|---|
| 2 | none | No terminal, `--passphrase-fd`, or no single card to open. |
| 3 | `key-expired` | The current key has ended. |
| 3 | `key-not-in-certificate` | The backup is not that of an encryption subkey of the newest certificate. |
| 3 | `backup-missing`, `backup-wrong` | The backup of the current key is missing, or is not that file. |
| 3 | `old-backup-unopened` | The card holds an older key and its backup does not open. Nothing is sent; the card keeps that key. |
| 3 | `sealed-secret-missing`, `sealed-secret-wrong` | The sealed file of the card. |
| 3 | `card-loads-full` | The history holds as many loads as ritueel reads. |
| 4 | `wrong-passphrase` | The passphrase did not open the backup. |

The refusals of the card are [on the cards page](/reference/cards/#loading-the-encryption-key).

**After a stop**, the card may hold the new key, the old one or none. Run `ritueel close`, then `apply`: the new run reads the slot and completes the load. If the stopped run said that the card refused its Admin PIN, raise `admin_pin_generation` first.

### Replacing the key

Raise `encryption_generation` by one. `apply` makes a new key, and then loads each card, one run each. The old subkey is not revoked: senders use the newest one. The old backups stay.

A card holds one decryption key. After a replacement it does not open old mail: [open the old backup in GnuPG](/guides/personal-openpgp/#open-a-backup-by-hand). That is why a load overwrites an older key only after its backup opened. Every card that has a card file gets the newest key; an old card after the birth is the exception (not built yet). Read old mail with the old backup.

## Retiring a subkey

A subkey that is replaced is retired by a revocation with the reason "superseded", dated on the day of the switch, or by expiry; "compromised" is for compromise only ([record 0008](../decisions/0008-a-persons-own-key.md)). What the verifiers do with each was measured on 2026-11-10: [the research note](/research/openpgp-subkey-retirement-2026-11-10/).

## Changing a name or address

Adding and retiring a user ID of an OpenPGP primary is a ceremony like any other: a new self-certification by the primary, and the old user ID gets a revocation that says it is no longer valid, not compromised. The fingerprint and all trust stay, which a new key for a new address would lose. It is done by editing the wanted user IDs and running `apply`, and for a person's own key it is part of M3 ([record 0008](../decisions/0008-a-persons-own-key.md), rule 16). The adoption applies the wanted user IDs in its own ceremony. A change of the user IDs after an adoption is not built. A published copy of the old user ID cannot be withdrawn; the revocation is what servers and hosts can show. After the ceremony ritueel prints the next steps; the guide is [After a ceremony](/guides/after-a-ceremony/).

## Follow-ups

- The personal bundle and its first `apply`, the ceremony of the day-to-day subkeys, the adoption of a primary, the encryption subkey with its wrapped backup, the output and the tests on a rehearsal card ([issue #18](https://github.com/truvity/ritueel/issues/18)).
- Stage two on the root cards, after the card proofs ([issue #11](https://github.com/truvity/ritueel/issues/11)).
- The schema of `ritueel.yaml` for `kind` and `person`, and the vectors of the `openpgp-card` proof ([issue #18](https://github.com/truvity/ritueel/issues/18)).
