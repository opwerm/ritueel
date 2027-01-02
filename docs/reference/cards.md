---
title: Cards, the card files and the attestation bundle
description: The four kinds of card, the card file and the card map, the checks made on a card, and the attestation files kept for each root key
sidebar:
  order: 9
---

*Partly built. This is the page that [record 0003](../decisions/0003-root-cards.md) leaves for the formats of the `piv` store; the code is [issue #11](https://github.com/truvity/ritueel/issues/11): the card files come with M2, the card maps with the card check (M6), and the `piv` store and the card adoption with M6. Four parts are built: the check of an attestation chain for a hand-off request, in `internal/handoff/evidence`, which `check request` runs, and `apply` for a subkey of a person's key; the maker certificates of [the attestation bundle](#the-attestation-bundle) below; the wanted card file, in `internal/wanted` and `internal/cards`: `apply` reads every card file and stops when one fails, and holds the attested serial number of a key on an OpenPGP card to the card file that the delegation names; and the commands to the OpenPGP application of a card over USB, in `internal/smartcard` (the reads, the PINs, the birth and use of a key and its attestation), which `apply` runs to make a key on a day-to-day card ([what is built](#what-is-built-for-a-day-to-day-card)). A real card (firmware 5.8.0) has answered the reads, the check and the change of the PINs, the birth and use of a key and its attestation. A whole run of `apply` has worked on one, with a test key, with touch off and with touch on. A decipher with touch on and cached has worked too ([measured 2026-12-25](../research/yubikey-openpgp-touch-and-x25519-load-2026-12-25.md)). A missed touch on an authentication and the fixed touch setting are not tried on one. A set-up of the Admin PIN has worked on one too, also after a stop ([measured 2026-12-25](../research/yubikey-openpgp-card-set-up-2026-12-25.md)). `apply` also adopts a root card, answers a request for its secrets and makes keys in its PIV application ([rehearsals](../research/rehearsals-on-real-cards-2026-12-27.md), with test keys). The card maps, the command `check cards` and the `piv` store for intermediates are not built. `apply` runs [the set-up of the Admin PIN](#setting-up-the-admin-pin), and a run that makes or loads a key reads that PIN from the sealed file. One has taken [a loaded key](#loading-the-encryption-key) through the command ([measured 2026-12-25](../research/encryption-key-on-a-card-2026-12-25.md)). The rows of slots are in that record; [the columns of a row](#the-slot-map) are below.*

A root card is a hardware token that is used for the keys of roots only: the root keys of the holder's bundles and their [`backup-recovery` keys](#the-backup-recovery-key), each bundle in its own row, and the card's own jobs in row 1 ([record 0003](../decisions/0003-root-cards.md), rules 3 and 12). It is never also a day-to-day card, a server card or a rehearsal card. Before it holds anything, the holder sets its PIN with the maker's tool ([Prepare a root card](/guides/prepare-a-root-card/)). ritueel takes it only when it is empty: none of its 24 PIV slots holds a key or a certificate, and each one says so. Otherwise the app says so before the card gets a PIN, and the adoption stops before anything changes (`slot-occupied`), because another program may use what is there. A run that finishes a stopped adoption asks only for the four slots of its row. ritueel then adopts it, which replaces the PUK and the management key with random ones sealed in the bundle ([record 0003](../decisions/0003-root-cards.md)); it registers the card, checks it before every ceremony, and keeps the evidence that a key was born on it. A root card is used on the holder's workstation, under the four conditions of [record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md) (a touch for every signature, the number of signatures stated in the plan, no retry of a failed touch, and a check on a second device), or in the offline system, by the rules of the ceremony record ([record 0003](../decisions/0003-root-cards.md)).

## The four kinds

A card file names one of four kinds of card. A card has one kind and never changes it.

A server card works like a small do-it-yourself HSM, but it is an ordinary card, not a hardware security module product ([record 0003](../decisions/0003-root-cards.md)).

| Kind | What it is | What ritueel does with it |
|---|---|---|
| `root` | Holds root keys by row, and the `backup-recovery` keys of their bundles. | Adopts it, seals its secrets, checks its layout; used on the workstation or in the offline system, by the rules of the ceremony record. |
| `day-to-day` | A person's signing and authentication subkeys, and passkeys. | Adopts it; [sets its Admin PIN and seals it](#setting-up-the-admin-pin) (`apply` does the set-up; the adoption of a day-to-day card is not built). |
| `server` | Stays plugged into a server of a requester system and signs for its services. | Lists it and only ever reads it. Its slots follow the requester's layout. No adoption, no sealed file, no layout check. |
| `rehearsal` | Practice and tests. It never holds a real key, may be reset, and serves only a test root. | Sets up its Admin PIN as on a day-to-day card. The M1 proofs and the drills use it. |

## The slot map

*Version 2. Nothing writes `slot_map_version` yet.* Rows 2 to 6 of a root card each belong to one bundle, four slots in four columns ([record 0003](../decisions/0003-root-cards.md), rules 3, 4 and 24):

| Column | Purpose | Algorithm | Operation | PIN, touch | Slot in row 3 |
|---|---|---|---|---|---|
| 1 | `x509-root` | ECDSA P-384 | Sign | Always, always | `86` |
| 2 | `openpgp-primary` | ECDSA P-384 | Sign | Always, always | `87` |
| 3 | `ssh-break-glass` | ECDSA P-384 | Sign | Always, always | `88` |
| 4 | `backup-recovery` | ECDH P-384 | Key agreement only | Always, always | `89` |

Version 2 gives column 4 its purpose and moves nothing. What was adopted, born or recorded under version 1 stays valid, and under version 1 column 4 is empty. A personal bundle has only column 2 in both versions.

A bundle's first keys on a card take the lowest empty row not declared for another bundle (record 0003, rule 29). A slot that a bundle leaves out stays free. The break-glass SSH CA key of a root on cards may come later ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 29).

A company's root on root cards is born in one ceremony. Each card gets the X.509 root key, the OpenPGP release primary and, when the bundle has one, the `backup-recovery` key (record 0003, rule 31). The cards of a [certificate root](/reference/ceremony-record/#a-certificate-root) get no OpenPGP primary, and its slot of the row stays empty.

### The `backup-recovery` key

*Built as part of the [birth of a company's root](../guides/company-root-on-two-cards.md), and proven with test keys only. No program that seals backups to it is offered.* It is no root key ([record 0002](../decisions/0002-where-a-key-lives.md), rule 29): it signs nothing, is in no root list and has no revocation signature or removal authorisation.

- It only agrees keys, with a PIN and a touch at each use.
- Each card of a pair has its own, born on it and attested. It is never copied.
- It is one half of a backup recovery key. The other half is an ML-KEM-1024 key on [paper](/reference/recovery-paper/), and a backup opens only with both (not offered yet, [record 0015](../decisions/0015-a-backup-recovery-key-is-a-pair.md)). That half is made in software and is not attested.
- A program that seals the holder's backups may encrypt to the two public halves together. Another program may use this one slot of a root card, only in an emergency and only on the holder's ceremony workstation (record 0003, rule 30).
- Three wrong PINs in any program lock every bundle on the card.
- A lost card is one recipient fewer: the holder removes it from the program that seals the backups.

## The cards of a person after the birth

A lost day-to-day card is revoked with [`revoke --card`](/reference/cli/#revoke-for-a-persons-key), and `ritueel` writes nothing more to it.

After the [birth of a published primary](/reference/personal-openpgp/#stage-two-primaries-born-on-root-cards), a person's daily keys involve three cards ([record 0008](../decisions/0008-a-persons-own-key.md), rules 25 to 30):

| Card | Kind | What a run does with it |
|---|---|---|
| Old day-to-day card: a run, a stopped one included, used it for a key of the adopted primary | `day-to-day` | Writes nothing to it: no set-up, no new key, no load. Keep it; it still reads old mail. |
| New day-to-day card | `day-to-day` | Sets it up, makes its keys and loads the encryption key. |
| Root card of the published primary | `root` | Signs the bindings. |

A test key uses `rehearsal` cards in these places.

:::note[Proposed]
How a run tells two plugged-in cards apart is proposed, awaiting the maintainer's word:

1. `--card-port PORT` names the day-to-day card only.
2. The root card is found by the serial number of its card file.
3. Each line that asks for a PIN or a touch says "root card" or "day card".
:::

## Files

| Path | Written by | Holds |
|---|---|---|
| `want/cards/NAME.yaml` | A person | The card file: one for each card this bundle uses, of any of the four kinds. It holds the card's serial and kind, the applications the bundle uses, and the rows of other bundles that the card declares. |
| `cards/NAME.yaml` (proposed path, under `seen/`; the folder name is decided, [record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 37) | ritueel | The map of one card: every slot of its PIV, OpenPGP and FIDO2 applications and what it is used for. |
| `sealed/cards/NAME-<8 hex>.age` | ritueel | This bundle's own copy of the card's secrets ([the sealed file](#the-sealed-file)): the management key and PUK, and on a day-to-day or rehearsal card the OpenPGP Admin PIN. Each is sealed under a passphrase of its own ([record 0003](../decisions/0003-root-cards.md), rule 15). A new secret is a new file. Built for the Admin PIN of a day-to-day or rehearsal card, and for the PUK and the management key of a root card. |
| `roots/<label>/attestation/slot-<slot>.pem` | ritueel | The attestation certificate of one key, as the card made it: one file for each key born for the root key, the `backup-recovery` key included, in the slots of this bundle's row. |
| `roots/<label>/recovery.pub.pem` | ritueel | The public half of the `backup-recovery` key on the card of this root key; the ceremony record holds its digest. |
| `roots/<label>/recovery-pair.json` | ritueel | The public halves of the recovery pair: the P-384 key of `recovery.pub.pem` and the ML-KEM-1024 key of the [paper](/reference/recovery-paper/). The ceremony record holds its digest. A bundle has both files or neither. |
| `roots/<label>/recovery-software-pair.json` | ritueel | The public halves of the [pair in software](/reference/recovery-software/), one for a birth, under its first label only. Its private halves are never in the bundle. |
| `roots/<label>/attestation/card.pem` | ritueel | The token's own certificate (slot `f9`), which signed the slot certificates. |
| `roots/<label>/attestation/result.json` | ritueel | What ritueel read and checked, as below. |

A sealed file is not public material: it is only as safe as its passphrase. The other files are public material. A person writes the card file; ritueel writes the card map from the read-only check below, and nobody edits it by hand. The attestation files are written at the first `apply` and at an `apply` that adds a root key, once, and never changed: a replacement key is born beside the old keys, in the row kept free for it, and has its own files ([record 0003](../decisions/0003-root-cards.md)).

## The card file and the card map

:::note[Proposed]
[Record 0003](../decisions/0003-root-cards.md), rule 5, and [record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 5, decide what the bundle holds for cards: one wanted card file for each card, which a person writes, and one card map for each card, which ritueel writes. The members of the card file are built as they are written below. The file names, the members and the values of the card map are the proposed shape, and are fixed with the card proofs (M1).
:::

A person writes the card file ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 5). ritueel writes the card map from the read-only check, and nobody edits it ([record 0003](../decisions/0003-root-cards.md), rule 5). The plan names a card that the ceremony adopts, so that the person confirms it.

### The card file, `want/cards/NAME.yaml`

```yaml
version: 1
serial: "00000000"
kind: root
applications: [piv]
```

| Member | Meaning |
|---|---|
| `version` | `1`. |
| the file name | The holder's name for the card, not its serial ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 5). It names the card's map file and its sealed file. |
| `serial` | The serial number the card reports about itself, as a string of 1 to 10 digits, written in quotes. Two serials are the same card when their numbers are equal, so `"0123"` and `"123"` name one card. It identifies the card in every later check. A serial is never reused for another holder's role ([record 0003](../decisions/0003-root-cards.md), rule 5). |
| `kind` | `root`, `day-to-day`, `server` or `rehearsal` ([the four kinds](/reference/cards/#the-four-kinds)). A card has one kind and never changes it. |
| `applications` | The applications of the card that this bundle uses: a list of 1 to 3 of `piv`, `openpgp` and `fido2`, none twice. |
| `other_rows` | Optional. The rows of other bundles that this card holds, as numbers from 2 to 6, none twice, at most 5. Only a card that uses `piv` has them. A card file never holds another bundle's name. An empty list means the same as no member. |
| `admin_pin_generation` | Optional. The generation of the card's Admin PIN: a whole number from 1. Absent means 1. |
| `decryption_touch` | Optional. The touch setting of the decryption key: `on` or `cached`. Absent means `on`. Only a card of kind `day-to-day` or `rehearsal` that lists `openpgp` has it. `off` is refused, because the PIN alone would then decrypt. `fixed` and `cached-fixed` are refused, because only a reset changes them again. [The load of the encryption key](#loading-the-encryption-key) sets it. A changed value makes the load due again. |

A card file also declares the rows of other bundles that the card holds, in `other_rows` ([record 0003](../decisions/0003-root-cards.md), rule 10; [a pair shared by bundles](/reference/cards/#a-pair-shared-by-bundles)). Adoption replaces the management key by a random one that needs a touch to use, sealed in the card's [sealed file](#files); nothing else is accepted for a root card (record 0003, rule 15). The one-time-code application is switched off on the root and day-to-day cards that ritueel adopts (record 0003, rule 16). The version of the slot map in force is written into every ceremony record (record 0003, rule 4).

The schema of the card file, in JSON Schema (draft 2020-12), which the code is checked against:

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["version", "serial", "kind", "applications"],
  "properties": {
    "version": { "const": 1 },
    "serial": { "type": "string", "pattern": "^[0-9]{1,10}$" },
    "kind": { "enum": ["root", "day-to-day", "server", "rehearsal"] },
    "applications": {
      "type": "array",
      "minItems": 1,
      "maxItems": 3,
      "uniqueItems": true,
      "items": { "enum": ["piv", "openpgp", "fido2"] }
    },
    "other_rows": {
      "type": "array",
      "maxItems": 5,
      "uniqueItems": true,
      "items": { "type": "integer", "minimum": 2, "maximum": 6 }
    },
    "admin_pin_generation": { "type": "integer", "minimum": 1, "maximum": 999999999 },
    "decryption_touch": { "enum": ["on", "cached"] }
  }
}
```

Rules that the schema cannot state:

- `other_rows` is allowed to hold rows only when `applications` holds `piv`, because a row is four PIV slots.
- `decryption_touch` is allowed only on a card of kind `day-to-day` or `rehearsal` whose `applications` holds `openpgp`.
- The name of the file is 1 to 63 characters of lower-case letters, digits and hyphens, and ends in `.yaml`.
- Two files do not name one card: the same number is one card, however many zeros come before it.
- The file is strict YAML, as for the other wanted files ([the wanted files](/reference/bundle/#the-wanted-files)): an unknown member is an error that names it.
- The members `holder` and `kept` are not read in this version. A file that holds one is refused with that reason, so that a holder who followed the older row of the bundle page finds it.

A card file that declares a row of another bundle looks like this:

```yaml
version: 1
serial: "00000001"
kind: root
applications: [piv, openpgp]
other_rows: [3]
```

A serial number is the holder's own data and sits in the holder's bundle, not in this repository ([public content](/contributing/public-content/#hardware-tokens)).

### What is read without a card

`ritueel apply` reads every card file under `want/cards/` before anything else is written, and stops with exit code 1 when one fails its check or when two name one card. `ritueel status` will list the cards and these findings. Nothing here reads a card.

The two findings are `card-file-invalid`, a file that fails its check, and `card-serial-twice`, a file that names a serial number that an earlier file already names.

### The map of one card, `cards/NAME.yaml`

One file for each card. It lists every slot of the card's PIV, OpenPGP and FIDO2 applications and says what the slot is used for. An unused slot is listed as unused, so that the read-only check can compare the whole card with the file.

```yaml
version: 1
name: root-a
slots:
  - { application: piv, slot: 9a, use: unused }
  - application: piv
    slot: 9c
    row: 2
    use: x509-root
    root: A
    algorithm: ecdsa-p384
    pin_rule: always
    touch_rule: always
    public_key_sha256: "<sha-256 of the public key>"
    born_at: 2026-11-15T12:00:00Z
    attestation: roots/A/attestation/slot-9c.pem
```

| Member | Meaning |
|---|---|
| `application`, `slot` | The application (`piv`, `openpgp` or `fido2`) and the slot or the key position in it. |
| `use` | What the slot is for: `unused`, or a purpose such as `x509-root`, `openpgp-primary`, `ssh-break-glass`, `backup-recovery` or `unlock-key`. |
| `row` | For a PIV slot of a root card: its row in the slot map. |
| `root` | For a used slot of a root key: the root key's label. |
| `algorithm` | The key's algorithm. |
| `pin_rule`, `touch_rule` | `never`, `once`, `always` or `cached`, as the slot certificate states them. For a root key and a `backup-recovery` key both are `always`. |
| `public_key_sha256` | The SHA-256 of the DER `SubjectPublicKeyInfo` of the public key. |
| `born_at` | The time the key was born, UTC. |
| `attestation` | The path of the attestation file of the key, in the bundle. |

The format of this map is not fixed: nothing writes it yet. It is meant to be version 1, after the card proofs (M1), when the read-only check meets a real card.

### A pair shared by bundles

A bundle that shares a pair of root cards with another keeps its own card files and its own sealed copy of the card secrets ([record 0003](../decisions/0003-root-cards.md)). As plain consequences: the card has one PIN, one PUK and one management key for all the bundles on it; a sealed copy that falls out of step with the card shows as check 7, `management-key-unsealed`; and a lost card is one transition in each bundle on it.

A second bundle cannot adopt the cards again. It gets its sealed copy from the first bundle ([record 0003](../decisions/0003-root-cards.md), rules 9, 27, 28 and 32). The second bundle is a company's, and its card file declares the rows of the first bundle in `other_rows`.

A company's bundle for a certificate root can instead adopt two root cards itself: a card file without `other_rows` asks for that, and the bundle uses row 2. A bundle that has a GPG release key still takes its cards from the bundle that adopted them. The bundle of a certificate root does not answer a request for card secrets, so another bundle cannot take its cards from it.

Built: `apply` writes the request, answers it and takes the answer in. It passed a [rehearsal on real cards](../research/rehearsals-on-real-cards-2026-12-27.md) with test keys. The formats are [the two files](/reference/bundle/#the-layout) and [the answer's ceremony](/reference/ceremony-record/#the-plan-of-an-answer-to-a-request-for-card-secrets).

1. **Request.** When a birth is due and an answer is missing, `apply` in the second bundle writes `requests/card-secrets-<card>/card-secrets-<card>.card-secrets.json`, where `<card>` is the name of its card file. It holds no secret. There is no ceremony and no record, and `--plan-only` only prints it. A file that stands there with other bytes is refused.
2. **Answer.** Copy the request folder into the first bundle. The first bundle finds its own card by the serial. When that bundle is a person's and has not adopted the card yet, write the card file there, without `other_rows`: the request is then enough for `apply` to adopt the card first, with no main key on it, and the next `apply` answers. In a ceremony with a record, it opens its sealed file and asks twice for a hand-over passphrase, which differs from the file's. It writes `card-secrets-<card>.card-secrets.age` beside the request. It uses no card, no PIN and no touch. An answer that stands and is in no record is refused: delete it, then run `apply` again.
   - The request does not prove who made it. Answer only a request that you expect, and give the hand-over passphrase only to the person who asked you. The plan shows the request's SHA-256 digest, to compare with that person. Type a passphrase that is used for nothing else.
   - A cut write may leave a sealed copy of the secrets under a temporary name (`.rt-…`) in the request folder. The stopped run or `close` says so: delete that file by hand.
   - A request that a record answered gives a note. For a second answer, raise `admin_pin_generation` in the second bundle's card file, move its request folder out and keep it, and run `apply` there. Copy the new request over the old one in the first bundle, delete the old answer, and run `apply`. The second bundle asks only while its birth waits.
   - `check history` refuses a recorded answer whose card or sealed file no completed set-up or adoption of this bundle lists.
3. **Import.** Copy the answer back. The birth of the second bundle takes it in, before the first key. For each card it opens the answer and reads the card's counters. It proves the management key, then the PUK. It seals both under its own passphrase and ceremony name, reads the file back and opens it. All cards are proven and sealed before the first key, and the record of the birth lists the new files under `sealed/cards/`.

After the birth, delete the answer (`.card-secrets.age`) by hand, in both bundles. Do not commit it: it holds the card secrets under a passphrase that was said or sent. No record lists it as a file of its own, so deleting it breaks nothing. After a stopped birth, `close` lists the sealed file that stands, and the next birth uses the answer again. Keep the answer until a birth has completed.

A card that replaces one after the launch gets its secrets the same way, in its own birth.

The secrets are never on disk in the clear. Request and answer travel as in [record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md), rule 28. Neither ceremony record names the other bundle; each names the card by its serial. The six-monthly check and the proof of life run in each bundle and cover its own rows ([record 0007](../decisions/0007-changing-and-losing-a-root.md)).

:::note[Proposed]
How a second bundle lists a card that another bundle adopted is proposed, awaiting the maintainer's word, and is fixed with the card proofs (M1):

1. Each bundle's card files list the card for its own use. The same serial may be in several bundles. A bundle that uses the card only for the passkey lists it with `applications: [fido2]`. A row of another bundle is declared in `other_rows`.
2. In `cards/NAME.yaml` a slot of another bundle's row is listed as `use: other-bundle` with its `row` and no key hash, because a hash would go stale when the other bundle replaces a root.
3. Check 9 compares this bundle's own rows exactly and the rest against the built-in layout. A row of another bundle that the card file declares is not a failure; an undeclared occupied row is a finding; a key outside the layout still fails with `card-layout`.
:::

## What is checked on a card

Checks 5 to 10 apply to adopted cards (root, day-to-day), and checks 8 to 10 to root cards. For a `server` card the read-only check lists what it finds (serial, model, firmware, applications, slots as found) and fails nothing about its layout. For a `rehearsal` card, check 3 refuses it for any ceremony that needs another kind (`card-wrong-role`), so a real root key can never be born on it. A test root is the one root a rehearsal card serves.

:::note[Proposed]
How a test root is born on a rehearsal card (the first `apply` of a bundle made with `new --test-root`) is proposed and fixed with the card proofs (M1), and so is which of the checks above run for a test root on a rehearsal card. No flag is added for it.
:::

Before anything is written, in this order. A check that cannot run is `not-run` and the ceremony stops: it is never reported as passed ([principle 4](/principles/)). The code is the reason code of the command's JSON `reasons`.

| # | Check | Code | Exit |
|---|---|---|---|
| 1 | Exactly one card is the one chosen: the card named with `--with` (name proposed), or the only card connected. For a day-to-day card: with several cards plugged in, ritueel opens none, lists the USB ports and asks for `--card-port PORT` ([record 0008](../decisions/0008-a-persons-own-key.md), rule 18). That usage error has no code. | `card-ambiguous` | 2 |
| 2 | No other program holds the card (`scdaemon`, a PKCS#11 module). The message names the way to free it. | `card-held` | 4 |
| 3 | The serial is in a card file with the kind the ceremony needs, and the bundle's row is free or holds the key the bundle says; a card that is not adopted yet is adopted by the ceremony, and the plan says so. A day-to-day or rehearsal card that needs [its set-up](#setting-up-the-admin-pin) gets that first, in a ceremony of its own. | `card-unknown`, `card-wrong-role` | 3 |
| 4 | The firmware is at least `policy.min_firmware`, and for a root card at least 5.7.4. | `firmware-old` | 3 |
| 5 | On a root card, the PIN has at least three tries left. On a day-to-day card, each PIN has at least two. A rehearsal card counts as the kind it rehearses ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md), rule 19). A run that finishes a stopped set-up needs three tries of the Admin PIN. | `pin-tries-low` | 4 |
| 6 | The PIN, the PUK and the management key are not the factory values. On a day-to-day card, the typed user PIN is not the factory one, and the card takes it and the sealed Admin PIN. A [set-up](#setting-up-the-admin-pin) asks for the current Admin PIN instead. | `pin-default`, `puk-default`, `management-key-default`, `wrong-pin` | 4 |
| 7 | The management key is the sealed one: it opens with the secret sealed in the bundle, and the card needs a touch to use it. | `management-key-unsealed` | 3 |
| 8 | Every slot the ceremony will write is empty, and every slot it will use holds the key the bundle says. On a day-to-day card, the plan may name a key to destroy, and the touch setting of each slot to be written can still be changed. | `slot-occupied`, `slot-mismatch`, `touch-fixed` | 3 |
| 9 | Every used slot of this bundle's rows carries a placeholder certificate, and the whole card equals the built-in layout of its rows. Anything else on the card is reported. Proposed. A row of another bundle that the card file declares is not a failure; an undeclared occupied row is a finding; a key outside the layout still fails ([a pair shared by bundles](/reference/cards/#a-pair-shared-by-bundles)). | `card-layout` | 3 |
| 10 | After a key is made: its attestation chains to the maker's pinned root through the attestation bundle, its public key is the one the card reports, and its policies are what `policy` asks (PIN `always`, touch `always`). | `attestation-failed`, `policy` | 3 |

The firmware floor of check 4 is ritueel's own rule ([record 0003](../decisions/0003-root-cards.md)); that deleting one slot works on that firmware is tried on a rehearsal card in M1. Check 6 reads whether each secret is still at its factory value from the card's own report (firmware 5.3 and later), as `ykman piv info` does when it prints "Using default PIN" (ykman 5.8.0, source read 2026-11-02). ritueel never guesses a PIN to find out. Where a card cannot report it, the check is `not-run` and the card is refused. That the report spends no PIN try is measured on a rehearsal card before the store is called supported ([issue #11](https://github.com/truvity/ritueel/issues/11)).

Measured on 2026-11-12 with age-plugin-yubikey 0.5.1 on a YubiKey 5 with firmware 5.2.6: asked to generate a key with no slot named, the plug-in skipped a slot that held a key and a placeholder certificate (check 9; [record 0003](../decisions/0003-root-cards.md), rule 17), and took the next slot, which held a key but no certificate; it replaced that key without a question. So a key in a slot without a certificate is not protected. On a card at factory values the same run also changed the PIN, set the PUK equal to the new PIN and replaced the management key with one that the PIN protects. The limits are one card, one firmware, one version of the plug-in, and a placeholder made by the vendor tool, not yet by ritueel.

### What is built for a day-to-day card

`apply` [loads the encryption key](#loading-the-encryption-key) (X25519, made in software) into the decryption slot. A real card (firmware 5.8.0) has taken a key through this command, and GnuPG 2.4.8 decrypted through it with touch off ([measured 2026-12-25](../research/encryption-key-on-a-card-2026-12-25.md)); the automated tests use a model of a card. A real card (firmware 5.8.0) took a key that the card layer loaded, clamped and not clamped, and deciphered as the software did ([measured 2026-12-25](../research/yubikey-openpgp-touch-and-x25519-load-2026-12-25.md)). A decryption by GnuPG with a real touch is not tried.

`apply` checks the one card of a ceremony that makes a key in its OpenPGP application ([the ceremony](/reference/personal-openpgp/#the-ceremony-of-a-day-to-day-subkey)). The card store is `openpgp-card`. Nothing is written before these checks pass.

| Check | What is built | Code | When |
|---|---|---|---|
| 1 | The only card connected, or the card at `--card-port PORT`. No card, or a port with no card, is a usage error too. | none | Before the confirmation |
| 2 | Another program that holds the card. `gpgconf --kill scdaemon` lets go of it; ritueel does not run that. | `card-held` | Before the confirmation |
| 3 | The serial number is that of the card of the plan. | `card-unknown` | Before the confirmation |
| 4 | The firmware is at least 5.7.4 and at least `policy.min_firmware`. | `firmware-old` | Before the confirmation |
| 5 | The user PIN and the Admin PIN each have at least two tries left. | `pin-tries-low` | Before the confirmation |
| 8 | Each slot to be written is empty, or holds a key that the plan names to destroy. | `slot-occupied` | Before the confirmation |
| 8 | The touch setting of each of those slots can be changed. | `touch-fixed` | Before the confirmation |
| 6 | A typed factory user PIN is refused and not sent. | `pin-default` | After the confirmation |
| 6 | The card takes the typed user PIN and the Admin PIN of [the sealed file](#the-sealed-file). A wrong PIN spends one try and is not sent again. | `wrong-pin` | After the confirmation |

Check 6 does not read from the card whether a PIN is still the factory one. It compares what was typed. A card that keeps a factory user PIN therefore refuses any other one, and that spends a try.

The Admin PIN is not typed. It is read from [the sealed file](#the-sealed-file) that the record of the card's set-up names. Before the confirmation, ritueel names that file and checks its digest. It opens the file after the passphrase of the key file, and then asks for the user PIN. A card that refuses the sealed PIN was changed with another tool, set by another bundle, or reset. Then raise `admin_pin_generation` and run `apply`, which asks which PIN the card has.

Check 10 comes after the key is made, so a failure stops the run after the attempt (exit code 1). It holds the attestation to the maker's certificates, the new key and the touch setting of the delegation. The attestation states no PIN rule, so none is checked. Checks 7 and 9 are for other cards.

### Loading the encryption key

A run that loads a card does one card and uses no main key. It needs the backup of the key and the sealed file of the card ([the ceremony](/reference/personal-openpgp/#the-load)). A card of the kind `day-to-day` with `openpgp` is due when its set-up is complete and no load of the current key with the wanted touch setting is recorded on that set-up. A test key uses `rehearsal` cards instead.

Every card gets the newest key. No setting pins a card to an older one. After the birth of a published primary, an [old card](#the-cards-of-a-person-after-the-birth) is the exception (not built yet).

The decryption slot decides what happens. ritueel compares the public key in the slot, not its fingerprint:

| The slot | The run |
|---|---|
| Empty | Loads the key. |
| Holds the current key | Sends no key; writes what differs and records the load. |
| Holds an older key that the history says this card may hold | Overwrites it. The backup of that one key must open first. |
| Holds anything else | Refused (`slot-occupied`); nothing is sent. |

The run sets the touch setting before it sends the key, and reads the public key, the fingerprint and the setting back. Every decryption then needs a touch: with `cached`, one touch lasts 15 seconds. The card needs two tries left of its Admin PIN, which is read from the sealed file and sent once. The user PIN is not asked.

A refusal of the load writes nothing to the card:

| Exit code | Code | When |
|---|---|---|
| 3 | `slot-occupied` | The slot holds a key that the history does not know this card holds. |
| 3 | `touch-fixed` | The touch setting of the decryption slot cannot be changed. |
| 3 | `old-backup-unopened` | The card holds an older key and its backup does not open. The card keeps that key. |

`card-unknown`, `card-held`, `firmware-old`, `pin-tries-low` and `wrong-pin` mean what they mean [above](#what-is-checked-on-a-card). The refusals of the files are [in the ceremony](/reference/personal-openpgp/#the-load).

### Every six months

The card check above runs every six months, with a proof of life, between the yearly ceremonies. [record 0007](../decisions/0007-changing-and-losing-a-root.md) decides the rhythm; the proof of life is a short test that the card still works for its holder; its exact steps are written here when the check is built. Showing when a card was last checked in `ritueel status` is tracked in [issue #30](https://github.com/truvity/ritueel/issues/30).

## Setting up the Admin PIN

`apply` sets a random OpenPGP Admin PIN on a `day-to-day` or `rehearsal` card whose card file lists `openpgp`, and seals it in the bundle ([record 0003](../decisions/0003-root-cards.md), rules 14, 15 and 23). The set-up does not change the user PIN, and does not switch off OTP (record 0003, rule 16). It worked on a real card with firmware 5.8.0, also after a stopped run ([measured 2026-12-25](../research/yubikey-openpgp-card-set-up-2026-12-25.md)).

### When a card is set up

- A card is due when no completed record names a sealed file for its name and serial number. So a new card under an old name is due.
- The card file may hold `admin_pin_generation`, a whole number from 1; without it the value is 1. A number above the recorded one makes the card due again. Old sealed files stay.
- A set-up is a ceremony of its own. When a delegation needs a key on a due card, the plan holds the set-up only. It leaves the keys out and says: set the card up first, then run `apply` again.
- A due card that no delegation needs is planned only when nothing else is due.
- One ceremony uses one card. Of several due cards, the first by name is taken.
- While a person's published primary is wanted and not born, the set-up of a new card [waits for the birth](/reference/personal-openpgp/#what-waits-for-the-birth), and `apply` says so.
- That card is taken even if you do not have it at hand; taking `openpgp` out of its card file leaves it out.

A card has one Admin PIN for every bundle. A second bundle sees a due card whose PIN is not the factory one, and cannot tell it from a PIN set by hand. If you type the PIN from the first bundle's file there, the first copy goes stale: its next key ceremony spends a try. Keep one bundle for a card, or reset the card first. A reset of the OpenPGP application erases every OpenPGP key of the card, the signing and authentication keys too. After one, raise `admin_pin_generation` in the bundle that had set the card up, before its next `apply`.

### The sealed file

The path is `sealed/cards/NAME-<8 hex>.age`: the card file's name and the first eight characters of the SHA-256 of the file. It is a binary age file with one scrypt stanza of work factor 18, checked like a key file. It is written with mode 0600, which is not checked on read.

It opens with a passphrase that you type twice. It is not opened through the key file, and a set-up needs no key file and no `--key-dir`. Prefer the passphrase that you already use for the key file or the backup. The file has no recovery key.

A set-up takes this passphrase from a terminal only, and refuses `--passphrase-fd`. A run with a card always needs a terminal. At a key ceremony, the passphrase of the key file is tried on this file, also one from `--passphrase-fd`. If it does not open it, the passphrase of this file is asked.

The content is one canonical JSON object, strictly read:

```json
{"version":1,"type":"card-secrets","card":"daily","serial":"123","generation":1,"ceremony":"<name>","secrets":[{"application":"openpgp","name":"admin-pin","value":"…"}]}
```

`secrets` is a list. A new entry name is a new version: the file of a root card holds `puk` and `management-key` and has `version` 2. From the first version, 0.1.0, on, both versions are [fixed](https://github.com/opwerm/ritueel/blob/main/GOVERNANCE.md#formats-fixed-by-the-first-version). The Admin PIN is 24 random characters from 32 unambiguous lower-case letters and digits, held to the card's maximum.

The record lists the file with its full SHA-256 ([the record](/reference/ceremony-record/#the-plan-of-a-card-set-up)). A run takes exactly that file, and checks the card, the serial and the generation inside it. At a key ceremony with a main key in a file, the passphrase of the key file is tried on it first. If that does not open it, ritueel asks for the passphrase of the sealed file. Opening a file spends no try of the card.

### The steps

1. The card is opened and checked: serial, firmware and tries.
2. You confirm. The words say: a random Admin PIN is set on this card, it is sealed in the bundle first, you will not know it, and a copy in another bundle stops working.
3. You type the passphrase of the sealed file twice.
4. You type the current Admin PIN. An empty answer means the factory PIN. A typed `12345678` is refused: press Enter alone if the card has the factory PIN. The card checks the answer.
5. The plan folder is written, unless `--plan-only` wrote it before.
6. The attempt is written.
7. The new PIN is sealed, written and flushed.
8. The file is read back and opened, and its content is compared with what was sealed.
9. The card changes the Admin PIN, and checks the new one.
10. The transcript and the ceremony record are written. Commit and back up the bundle now.

### After a stop

A **candidate** is a sealed file that only a closing record lists. A later run draws no new PIN while a candidate of the same generation stands: it finishes it, so the card has the old PIN or the candidate. When two candidates of one generation stand, ritueel cannot say which one the card has. It refuses, and you raise `admin_pin_generation`. While the attempt is open, `apply` makes no plan. A key ceremony on the card waits for the set-up.

| Stop | On disk | On the card | `status` and `check history` | `close` | Next run |
|---|---|---|---|---|---|
| Before the attempt | Plan folder | Old PIN | Clean | Not needed | The same set-up |
| After the attempt, no file | Attempt, maybe a temporary name | Old PIN | Critical; history clean | Records it | A new set-up |
| Sealed, not set | The sealed file | Old PIN | Critical; unfinished | Lists the file and its digest | Finishes the candidate |
| Set, answer lost | The sealed file | Old or new | Critical; unfinished | Lists it: the card may have either PIN | Finishes the candidate |
| Set, no record | File, maybe transcript | New PIN | Critical; unfinished | Lists the file and its digest | The candidate works; it is recorded |
| Record write unsure | Maybe `record.json` | New PIN | As the files say | Records it if the record stands, else only if it is absent | Nothing when the record stands |

A run that finishes a candidate opens the file. It collects and checks the old PIN before it sends anything: the one from the current sealed file, or the one you type, "the PIN that the card had before the stopped set-up", where empty means the factory PIN. Then it sends the candidate, and the old PIN only when the card refuses the candidate. If the card took the old one, it then changes it to the candidate.

A stopped set-up of a lower generation leaves a file that ritueel does not offer. You can [open it by hand](#open-a-sealed-file-by-hand) and type its PIN.

A set-up that a higher generation asks for does not try PINs in turn. You say which PIN the card has now: the factory PIN after a reset, the sealed one (its file is opened with its passphrase), or another one that you type. That one PIN is sent once, so two tries are enough. When such a run stopped, finishing it needs three tries, and the same question gives the old PIN.

### Tries

| Run | Needs | May be refused, once each | Fewest tries left |
|---|---|---|---|
| First set-up | 2 | The current Admin PIN | 1 |
| Set up again, for a higher generation | 2 | The one PIN that you name | 1 |
| Finishing a candidate | 3 | The candidate, then the old PIN | 1 |
| Key ceremony | 2 | The sealed Admin PIN | 1 |

The user PIN keeps its floor of two tries. A refused PIN is not sent again in the same run. With fewer tries than a run needs, it is refused and nothing is sent.

When the card refuses both PINs of a finish, one try is left, and ritueel sends nothing more. The right PIN, entered with another tool, gives the tries back. So does a reset, which erases every OpenPGP key of the card, the signing and authentication keys too. After a reset, raise `admin_pin_generation` before the next `apply`: without it that run sends the sealed PIN and spends a try.

### Refusals

`card-unknown`, `card-wrong-role`, `card-held`, `firmware-old`, `pin-tries-low` and `wrong-pin` mean what they mean [above](#what-is-checked-on-a-card). Two are new, with exit code 3:

| Code | When |
|---|---|
| `sealed-secret-missing` | The sealed file that the record names is not in the bundle. |
| `sealed-secret-wrong` | The file does not open as this card's file: another card, serial or generation. |

At a key ceremony, a file that is lost or changed before the run fails the check of the history first ([check history](/reference/cli/)). The codes above are for a file that changes during the run, or that holds another content.

### Open a sealed file by hand

1. Find the newest `history/*/record.json` that lists `sealed/cards/NAME-`. A newer closing record that lists one may hold the current file.
2. Check the file with `sha256sum` against that record.
3. Run `age -d FILE` and type the passphrase. The `value` of `admin-pin` is the PIN. It shows on your screen: do not send it to a file or a log.
4. Use it to unblock the user PIN, with `ykman openpgp access unblock-pin` or `gpg --card-edit`. If you change the Admin PIN by hand, the sealed file is useless. Then the card needs a new set-up: raise `admin_pin_generation` and run `apply`, which asks which PIN the card has.

### If the file or the passphrase is lost

The keys on the card still sign and decrypt with the user PIN. Nobody can make or replace a key there, change its touch setting, or unblock the user PIN. A reverted checkout or a lost stick can lose the file, so commit and back up after the set-up.

The only way back is to reset the card's OpenPGP application. It destroys every OpenPGP key of the card, the signing and authentication keys too, and the card data, and restores both factory PINs. PIV and FIDO2 should stay as they are; that is not yet checked. Then:

1. Raise `admin_pin_generation` and run `apply` until it has set the card up and [loaded the encryption key](#loading-the-encryption-key) from its backup ([record 0008](../decisions/0008-a-persons-own-key.md), rule 10).
2. Revoke the signing and authentication subkeys, and bind new ones under new delegation names ([record 0008](../decisions/0008-a-persons-own-key.md), rule 14).
3. Copy the bundle to another disk or stick now; commit it when you are at a computer with git.

A card that holds real root keys is never reset (record 0003, rule 17).

## A mistyped PIN of a root card

*Built, and tried with made-up cards only.* A ceremony sends the PIN of a root card only to a card with three tries left ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md), rule 19). One wrong PIN leaves two. To get back, you type the PIN once more: `ritueel cards check-pin CARD` at a terminal. The app asks for it by itself before a ceremony with such a card.

- The card is opened by its serial number. It is asked how many tries it has left before the PIN is asked for.
- The PIN is sent only with two tries or more, once. It is never sent to a card with one try or none, or to a card that does not say how many it has.
- A right PIN gives the card all its tries again. A wrong one leaves one try less, and ritueel does not send it again.
- It is no ceremony. It writes nothing into the bundle, and you type the PIN yourself each time ([record 0002](../decisions/0002-where-a-key-lives.md), rule 3).

With one try left, ritueel sends no PIN to the card any more. If you are sure of the PIN, use it once with the tool of the maker of the card, which gives the tries back. With no try left the card is locked and the keys stay on it: [unlock it](#a-locked-pin-of-a-root-card).

**A set-up that stopped.** A new root card can have your PIN while its PUK or management key is still that of the factory. The app then asks for that PIN again and finishes the set-up, and `check-pin` works on such a card. When ritueel sees no key on it and you do not know the PIN, you may empty the card. Look twice which card it is, and name it by its serial number, which `ykman list` shows: `ykman --device SERIAL piv reset`. That erases for ever all certificates and keys for signing in to computers and websites that other programs put into the card's "PIV" part. It leaves GPG keys and passkeys on the card alone. ritueel never does it for you.

The exit codes are those of the other card commands: 0 the card took the PIN; 2 no such root card, or no terminal; 3 the card was not found; 4 a wrong PIN, too few tries or a factory PIN; 1 another fault.

## One card: show, test, change, empty

*Built, and tried on simulated cards only.* A card has a page in `ritueel app` (Cards, a card, "See what is on it"), and the same acts at a terminal: [`ritueel cards show`, `test`, `change`, `reset`, `name` and `keep`](/reference/cli/#commands). Both give the same facts and ask the same yes.

- A typed PIN is sent once, and none to a card with one try or none. A value that the card says is the factory one is changed, not tested.
- The PUK and the GPG admin PIN of a card for which a folder keeps them in a locked file are not typed.
- Only the GPG part can be emptied. The yes is the name of the card and, when ritueel does not know a key on it, a second line. A card that holds a key in use, a card that a stopped plan names and a marked card are refused.
- "Never empty this card" is a mark in your list. To take it away you type the name of the card.

## Make a card blink

*Only the blinking itself was tried on real cards.* `ritueel app` makes a card blink over its passkey part, so that part must be on over USB and your user must be allowed to open the card's `/dev/hidraw*` node, which a Linux desktop with the usual udev rules for security keys gives to the person at the screen. A card that cannot blink is picked with a click in the list.

## A locked PIN of a root card

*Built, and tried with made-up cards only.* After three wrong PINs a root card is locked: it takes no PIN, also not the right one. **What is unchanged:** the keys are still on the card, and nothing was signed. `ritueel cards unlock CARD` at a terminal gives the card a new PIN with the PUK that the adoption sealed ([record 0003](../decisions/0003-root-cards.md), rules 21 and 23). ritueel never shows the PUK.

1. ritueel reads the folder of your keys. It finds the [sealed file of the card](#the-sealed-file-of-a-root-card) and the keys that your ceremonies made on it. After the birth of a company's root it takes the newer file that the birth sealed.
2. It opens the card by its serial number and reads the tries. The PIN must have none left and the PUK three. The keys on the card must be those of your records.
3. You type the passphrase of the sealed file, the new PIN twice, and the name of the card as your yes. A new PIN has 6 to 8 characters and is not the factory PIN.
4. ritueel sends the PUK and the new PIN once, and has the card check the new PIN once. It never sends the PUK a second time by itself.
5. It reads the keys again and compares them with those from before.

It is no ceremony. It signs nothing, makes no key and changes nothing that the bundle holds, so it has no plan and no record ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md), rules 2 to 4). It writes nothing into the bundle.

**A run that is cut.** If you pull the card, or the program ends, run the same command again. The card is locked as before, or it has the new PIN with all its tries. The next run reads which of the two it is before it asks for anything. When the card is not locked any more, it says so: check the new PIN once with `ritueel cards check-pin`.

| ritueel stops because | What you do |
|---|---|
| The PIN has tries left. | With two or more, use `check-pin`. With one, stop and look up the PIN. |
| The PUK is blocked too. | Nothing unlocks the card. It counts as [lost](../guides/lost-root-card.md). |
| The PUK has one or two tries. | Find out who sent a wrong one. Then unlock by hand, below. |
| The card does not take the PUK. | Look for a newer sealed file or your note. Without one, the card counts as lost. |
| The sealed file is gone or changed. | Take it back from your backup. |
| The sealed file is of another set-up. | Take the right file from your backup. |
| The set-up of the card is not finished. | Finish it first; `ritueel status` says how. |
| The card was set up with other keys. | Name their folder with `--dir`. |
| The card has other keys than your records. | It is not that card, or it was reset. Nothing is sent. |

**A day-to-day card** is not for this command. Its PIN is one of the OpenPGP application, and you unblock it with the Admin PIN: [open its sealed file by hand](#open-a-sealed-file-by-hand).

**By hand.** Without ritueel, open the sealed file with `age -d FILE` on a computer that you trust. The `value` of `puk` is the PUK. Then run `ykman --device SERIAL piv access unblock-pin`, with the serial number of that card, which asks for the PUK and a new PIN. Three wrong PUKs block the PUK for ever.

The exit codes: 0 the card has the new PIN; 2 no such root card, or no terminal; 3 a refusal, with nothing sent to the card, among them `pin-not-locked`, `card-unknown`, `card-of-other-keys`, `card-keys-differ`, `sealed-secret-missing`, `sealed-secret-wrong` and `unfinished-ceremony`; 4 the card, its tries or a passphrase, among them `puk-locked`, `pin-tries-low`, `wrong-pin` and `wrong-passphrase`; 5 not confirmed; 1 another fault, also a card that was pulled out.

## The sealed file of a root card

Decided in [record 0003](../decisions/0003-root-cards.md), rules 15 and 23, and built. The file holds the PUK and the management key, in the form [above](#the-sealed-file) with `version` 2.

- It opens with a passphrase of its own, typed twice and opened once before the card changes. No key file, passkey or recovery key opens it.
- If the file or the passphrase is lost, the keys on the card still sign with the PIN. The PUK and the management key are gone.
- A stopped set-up needs three tries left. The new secret is tried first, then the old one, once each.
- A second bundle on the card gets its own copy from the first ([a pair shared by bundles](/reference/cards/#a-pair-shared-by-bundles)).
- On firmware 5.8.0 a card says yes to its own PUK without changing it. A wrong PUK costs a try, and the right one gives all three back ([measured 2026-12-25](../research/yubikey-piv-puk-check-2026-12-25.md)).

## `result.json`

One canonical JSON object ([the common rules](/reference/ceremony-record/#common-rules)).

| Member | Meaning |
|---|---|
| `version` | `1`. |
| `store` | `piv`. |
| `serial`, `firmware`, `form_factor` | As read from the chain, not from the card's own claim. |
| `keys` | A list, one for each key: `{ "purpose", "row", "slot", "public_key_sha256", "pin_policy", "touch_policy" }`. `purpose` is `x509-root`, `openpgp-primary`, `ssh-break-glass` or `backup-recovery`; `public_key_sha256` is the SHA-256 of the DER `SubjectPublicKeyInfo`; the policies are `never`, `once`, `always` and `cached` as the slot certificate states them. |
| `attestation_bundle` | `{ "version", "sha256" }`: the attestation bundle that verified the chain. |
| `extra_intermediates` | True when a file given by `--extra-intermediates` supplied an intermediate that the attestation bundle lacked. |
| `checked_at` | The ceremony time. |
| `recovery_mlkem1024` | Only with a recovery pair: a sentence for a person, that the ML-KEM-1024 half was made in software, typed back from paper and is not attested. |

## The attestation bundle

The chain of a slot certificate is checked with ritueel's own copy of the maker's roots and intermediates, not with piv-go's built-in list, which lacks the intermediate that firmware 5.8 uses ([Card libraries and tooling](/research/card-libraries-and-tooling-2026-11-01/), measured 2026-11-01).

- **What it is.** PEM files in the source tree, embedded in the binary, byte for byte as the maker publishes them: the maker's current attestation root and every intermediate it publishes, for each maker. Beside them, in the source, the SHA-256 of the root's public key as a pin. A release carries the attestation bundle as it was on the day of the release, and `result.json` records its version.
- **What is built.** Yubico's files are in `internal/handoff/evidence/yubico/` (fetched 2026-12-24), and `ritueel check request` judges the stores `piv` and `openpgp-card` against them, with no flag. `ritueel apply` judges a subkey on a card against the same files. A token whose chain ends in an older root (firmware before 5.7.4) is refused. The intermediates of FIDO, the Security Domain and the YubiHSM are in the file and serve nothing. The chains of OpenPGP keys from one real card (firmware 5.8.0) have been verified against these files; no chain of a `piv` key has.
- **The levels of intermediates.** Yubico has two: one above each application's own (`Yubico Attestation Intermediate A 1` and `B 1`), which the PIV and the OpenPGP chains share, and the application's own, which signed the card's certificate. The certifier keeps the applications apart by the second.
- **What it trusts.** Only the pinned root. An intermediate is a helper that must chain to the root; nothing in a card's own answer is trusted ([the contract](/reference/hand-off-contract/#piv): "A root in the file is never trusted").
- **A card whose intermediate is missing** is refused with `attestation-failed` until the attestation bundle is refreshed. The holder may supply the missing intermediate with `--extra-intermediates FILE`; it is used only as a helper, so it still has to chain to the pinned root, and `result.json` says it was used.

### Refreshing it

A refresh is a reviewed change to the repository, made when a maker adds an intermediate or a root, and at least once before each release.

1. Fetch the maker's published files over HTTPS: for Yubico, `yubico-ca-1.pem` and `yubico-intermediate.pem` on `developers.yubico.com/PKI/` (read and fetched 2026-12-24: `Yubico Attestation Root 1`, and 15 intermediates).
2. Check that the root's public key still has the pinned SHA-256. A different root is not a refresh: it is a decision, and goes to the maintainer.
3. Replace the files, bump the version (the date), note the new SHA-256 of each file, and list each new intermediate of the PIV or the OpenPGP application by the SHA-256 of its certificate: one that is not listed serves nothing.
4. Run the test below, and commit the attestation bundle with the output of the diff of the certificate subjects and validity in the message.

### The test

A test with no hardware verifies a recorded chain for every firmware family the project supports (5.7 and later; older firmware chains to the earlier PIV root and is not in the first version). It fails when a chain does not verify against the attestation bundle, and it has three negative cases: a wrong root, a missing intermediate and a modified extension. A card is not needed to run it; one run on a real rehearsal card checks the same chain end to end ([issue #11](https://github.com/truvity/ritueel/issues/11)).

## Other makers

A maker joins the attestation bundle ([record 0003](../decisions/0003-root-cards.md)) when a key store for it is admitted, and a key store is supported only after it is proven ([record 0002](../decisions/0002-where-a-key-lives.md)). A token that offers no attestation has no attestation bundle and cannot hold a root key that others rely on ([record 0002](../decisions/0002-where-a-key-lives.md)).

## Follow-ups

- The `piv` store, the card maps, the checks, the attestation bundle and its test ([issue #11](https://github.com/truvity/ritueel/issues/11)).
- Measure that reading the factory-value report spends no PIN try, on firmware 5.8 ([issue #11](https://github.com/truvity/ritueel/issues/11)).

## Standards

| Standard | Used for |
|---|---|
| [RFC 5280](https://datatracker.ietf.org/doc/html/rfc5280) | Certificate path validation of the attestation chain. |
| [NIST SP 800-73-4](https://csrc.nist.gov/pubs/sp/800/73/4/upd1/final) | The PIV interface: slots, PIN and management key. |
| [Yubico PIV attestation](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-apps-piv.html) | The slot certificate, the token certificate and the extensions under `1.3.6.1.4.1.41482.3`. |
