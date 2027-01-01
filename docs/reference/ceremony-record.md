---
title: "The ceremony folder: plan, attempt, journals, ceremony record and transcript"
description: The files of a ceremony folder: the plan, the attempt, the two journals, the ceremony record written last and the transcript, with their compatibility rule.
sidebar:
  order: 5
---

*Partly built. These are the files that a ceremony of [record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md) writes into a ceremony folder: version 1 of the attempt, and [versions 1 and 2](/reference/ceremony-record/#versions-and-compatibility) of the plan and the ceremony record, under the rules of [record 0006](../decisions/0006-bundle-history-and-trust-files.md). The command `ritueel apply` writes them for the ceremonies that are [built](/reference/cli/#built-so-far), such as a test root, the adoption of a person's own key, the keys on root cards and a company's root, run directly or from a saved plan, and `ritueel check history` reads them. The command `close` writes a closing record for a stopped ceremony ([the closing record](/reference/ceremony-record/#the-record)). The trace area of the stick is not built. From the first version, 0.1.0, on, these formats are [fixed](https://github.com/opwerm/ritueel/blob/main/GOVERNANCE.md#formats-fixed-by-the-first-version). The code is [issue #9](https://github.com/truvity/ritueel/issues/9), in M2; it follows this page.*

A cite such as (0005 rule 12) names the rule that decides the statement. A statement marked Proposed is not decided and names its open issue. What is later is listed at the end.

## The ceremony folder

Every ceremony leaves one **ceremony folder**, `history/<ceremony>/`, in the history of [the bundle](/reference/bundle/#the-layout) (0006 rule 7). The history is the write-once part of the bundle: a ceremony only adds files, and every name it writes carries its identity (0006 rule 31). The files hold public material only: never a private key, a PIN, a passphrase or a revocation signature (0006 rule 1).

| File | Written at | Holds | Decided by |
|---|---|---|---|
| `plan.json` | With the plan | Every byte that will be signed, fixed in advance; what the plan applies and what it leaves out; the wanted files it used, by digest. | 0005 rule 7; 0006 rule 9 |
| `wanted/` | With the plan | Exact copies of the wanted files the plan used. They are copies, not wanted files. | 0005 rules 7 and 30; 0006 rule 7 |
| `attempt.json` | Before the first key is born; on the stick, as a record in the [trace area](/reference/trace-area/) first, and as this file when the ceremony ends | That keys or signatures may exist from this plan. | 0005 rules 10, 36 and 39 |
| `births.jsonl` | With the attempt | The birth journal. An adoption, which makes no key, leaves it empty. Once `attempt.json` of a birth of main keys exists, a planned key without a line may exist on its card. | 0005 rule 10 |
| `signatures.jsonl` | With the attempt | The journal of signatures. | 0005 rule 10 |
| `transcript.txt` | At the end | What ritueel printed. | 0006 rule 9 |
| `record.json` | Last | The ceremony record: what was checked, signed and written. | 0005 rule 12; 0006 rule 8 |

The names of the six files are decided (0006 rule 37), and so is the path `history/<ceremony>/plan.json` (0006 rule 9).

The folder of copies is named `wanted/`. The copies keep the paths they have in the bundle, under it.

`<ceremony>` is the name of the ceremony folder: its time as `YYYYMMDDThhmmssZ` in UTC, a hyphen, and the command, for example `20261120T100000Z-apply`. The time is the plan's `ceremony_time`, or for a closing record, which has no plan, the time it is written. The time is part of the identity of the name (0006 rule 31).

The name of an `apply` has no suffix. Two ceremonies of one second meet on one name, and the second one stops, because a folder that exists is never replaced (0006 rule 42). A closing record has the first eight characters of the digest of the attempt it closes.

Two commands leave a ceremony folder: `apply`, with the plan, and `close`, with a closing record (0005 rules 10 and 13). The folder of a closing record is `<time>-close-<8 characters of the attempt digest>`, where `<time>` is the time part of the name of the closed ceremony, so that an attempt can be closed once only; the time of the close is in `finished_at` and `confirmation.at`. It holds two files, `transcript.txt` and `record.json`: it has no plan, no attempt and no journal. `join` leaves none: it adds the ceremony folders of another copy as they are (0006 rules 35 and 36).

`revoke KEY` of [a person's primary](/reference/cli/#revoke-for-a-persons-key), born on a card or brought along, leaves a ceremony folder with a transcript and a record, and prints the end of the history. The record has the command `revoke`, one change `revoke-main-key`, the member `revokes`, and lists the files of the trust set that it writes. In a bundle that holds the brought-along primary alone, the root of the record has the store `software`. A trust set that shows the brought-along primary as revoked, with no `revoke` record, still reads, because versions 0.1.0 and 0.2.0 read it too and a revocation that verifies with the key must count, although `ritueel` itself writes no such set. `revoke KEY` of [a company's root key](/reference/cli/#revoke-for-a-companys-root-key) leaves one too, [with members of its own](#the-revocation-of-a-companys-root-key).

:::note[Proposed]
For every other `revoke`, whether it leaves a ceremony folder, a ceremony record and a printed end of the history is not decided ([#141](https://github.com/truvity/ritueel/issues/141)); it reads no plan. If it leaves no ceremony record, no ceremony record lists the trust set that it writes, and [the hash chain](/reference/ceremony-record/#the-hash-chain) check for such a trust set would report it.
:::

The adoption of a card leaves a ceremony record ([record 0003](../decisions/0003-root-cards.md), rule 15), and so does [the set-up of its Admin PIN](#the-plan-of-a-card-set-up). Both are built, the adoption for a root card.

## The order of writes

The steps of a write (whole or not at all, under a temporary name, then one rename) are on [the bundle page](/reference/bundle/#how-a-file-is-written) (0006 rule 31). A ceremony writes in this order:

| When | Writes | Decided by |
|---|---|---|
| First | The ceremony folder, `plan.json` and the copies in `wanted/`. With `--plan-only` ritueel stops here. | 0005 rules 7 and 13; 0006 rule 9 |
| Before the first key is born | On the stick: the attempt, as the first record of the trace area. Elsewhere: `attempt.json`; the journals are created with it. | 0005 rules 10, 36 and 37; 0006 rule 43 |
| While keys are born and signatures made | One line in `births.jsonl` after each key exists and one line in `signatures.jsonl` after each signature is made. On the stick, each line is a record in the trace area, and a record that says what is about to be done comes before each act. | 0005 rules 10 and 38 |
| At the end | On the stick: `attempt.json` and the journals, made from the trace area. Then `transcript.txt`, then the artifacts under names of their own (the trust set, the answers in `requests/`), and last `record.json`. On the stick, the end record in the trace area follows. | 0005 rules 12 and 39; 0006 rule 31 |

A wrong or missing confirmation writes nothing (0005 rule 9). Every artifact is checked against its request and the plan, with code that did not sign it, before it is written out (0005 rule 12).

The ceremony record is the last file a ceremony writes, because it lists the others by digest. A ceremony folder with no ceremony record is a ceremony that has not ended.

This order is built in `internal/ceremony` for a ceremony folder on a disk: the plan and the copies first, then the attempt and the two journals, then the transcript, and the ceremony record last, with each call out of order refused and nothing written. The trace area of the stick is not built.

## The states of a ceremony folder

A state is a fact on disk. Planned: the command `status ceremonies`, which is a usage error today, and the History entry of [the local page](/reference/wizard/) will show it.

| State | On disk | Fact decided by |
|---|---|---|
| planned | A plan and no attempt. Nothing was signed. | 0005 rule 10 |
| started | An attempt, as a file or as an open ceremony in the trace area, and no ceremony record. `status` reports it as critical (exit code 12) until a person closes it. | 0005 rule 10 |
| recorded | A ceremony record with the outcome `completed` or `declined`. | 0005 rule 12 |
| closed | A started ceremony that a closing record from `close` names. | 0005 rule 10 |

:::note[Proposed]
The facts are decided in the records of the last column. The names of the four states are Proposed ([#17](https://github.com/truvity/ritueel/issues/17)).
:::

## Common rules

The plan, the attempt and the ceremony record are JSON. They follow the JSON rules of the [hand-off contract](/reference/hand-off-contract/#messages-and-files): UTF-8 without a byte order mark, a member once, an unknown member is an error, integers only, times as `YYYY-MM-DDThh:mm:ssZ` in UTC, digests as SHA-256 in lower-case hexadecimal. An integer is between −9007199254740991 and 9007199254740991, the range that the canonical form of RFC 8785 holds exactly. The reader also refuses `null` and nesting deeper than 10,000 levels; `-0` is read as `0`, and a file that holds it is not canonical. ritueel writes them in the canonical form of RFC 8785, with no trailing newline, so a file's digest is the SHA-256 of its bytes and the same content gives the same digest on any machine. A reader verifies a digest over the bytes as stored and never re-serialises a file (0006 rule 5: everything the program writes is JSON or a standard format). A member that is optional is left out when it has no value: an empty text is never an absent member, and the reader refuses it. A path in these files has at most 12 elements.

The copies in `wanted/` are strict YAML, as the person wrote them. Their digest is also over the stored bytes ([the wanted files](/reference/bundle/#the-wanted-files); 0005 rule 6).

A **key fingerprint** in these files is the SHA-256 of the DER `SubjectPublicKeyInfo` for an X.509 key, and the version 4 fingerprint (40 hexadecimal digits) for an OpenPGP key, as in the contract.

## The plan

The plan fixes every byte to be signed in advance: the root keys, each key's fingerprint and key store, serials, times, the numbers of signatures and touches (0005 rule 7).

| Member | Meaning |
|---|---|
| `version` | The lowest version that can hold the plan: `2` for the ceremonies [listed below](#versions-and-compatibility), and `1` otherwise. |
| `ceremony` | The ceremony's name. |
| `command` | `apply`. |
| `arguments` | An object with every argument that changes what is signed: the cards named with `--with` and, when a person names a card other than the card of the year, the reason given (0007 rule 16). The names of `--allow-missing` (0007 rule 19) have a member of their own, [`without_requests`](/reference/ceremony-record/#the-renewal-of-a-companys-root). What is wanted is in the wanted files, not in the arguments. Flags that change only how ritueel runs (`--plan-only`, `--confirm`, `--output`, `--passphrase-fd`) are not in it. The flag names are on [the commands page](/reference/cli/#commands). |
| `made_at` | When the plan was written. |
| `ritueel` | The copy of ritueel that made the plan: `{ "version", "os_arch", "sha256" }`. That the plan records the digest of the ritueel binary that made it, and that the run uses that version, is decided (0005 rules 32 and 35). See the text below the table. |
| `ceremony_time` | The time every signature carries and every validity starts from. Drawn once, here (0005 rule 7). |
| `wanted` | A list of `{ "path", "sha256" }`: every wanted file the plan used, `ritueel.yaml` included, in path order. The digest is over the stored bytes (0005 rule 6). `wanted/` holds exact copies (0005 rule 7; 0006 rules 7 and 8). |
| `inputs` | A list of `{ "path", "sha256" }`: every other file the plan was made from, the request files among them, in path order. |
| `applies` | The changes the plan applies, each with its object. |
| `leaves_out` | The changes the plan leaves out, each with its object and the reason (0005 rule 7; 0007 rules 8 and 9). |
| `last_record_sha256` | The SHA-256 of the end of the history when the plan was made: the ceremony record that no other ceremony record names. Absent when there is none (0006 rule 8). A plan with no `last_record_sha256` belongs only to the first ceremony of a history that has no ceremony record. For a person who had no key before, that is the adoption of the first root card. |
| `root` | The root key that signs: `{ "label", "store", "x509", "openpgp", "test", "copyable" }`, with the two key fingerprints, `test` true for a test root or a test key of a person (0005 rule 26) and `copyable` true for a key file (0005 rule 27). It is the key chosen to sign: the card of the year, or the card a person named. A signature by another key has its own `key`. |
| `root_reason` | Present only when another card than the card of the year signs: the reason that the person gave (0007 rule 16). ritueel writes the reason itself when the card of the year has an end day and another card signs a request ([retiring a root key](/reference/transitions/#retiring-a-root-key)). |
| `requests` | A list, one for each request the ceremony answers: `{ "stem", "type", "request_sha256", "proof_sha256", "store", "key" }`, where `key` is the fingerprint of the requester's key. |
| `signatures` | The ordered list of every signature the ceremony makes, below. |
| `births` | Only in a ceremony that makes keys: the keys to be born, below. |
| `touches` | The number of touches the holder will give: one for each signature by a card, 0 for a key file or a cloud key (0005 rules 23 and 24). |
| `base_sequence` | The trust sequence of the newest trust set when the plan was made, the state it was made against. Absent in the birth of the first two main keys of a person who had no key before: there is no trust set yet. |
| `trust_sequence` | The trust sequence of the trust set the ceremony writes: `base_sequence` plus one (0006 rule 14). When a closing record lists the trust set of a stopped ceremony, the number of that set is used, and the next ceremony takes the number after it; `base_sequence` stays the set it was made against. |

`check history` reads the plan to check its digest and to link an unfinished ceremony. Today it requires only `version`, `ceremony`, `command` (`apply`) and `trust_sequence`. The list grows when the writer of the plan is built, as for [the ceremony record](/reference/ceremony-record/#the-record).

The member `ritueel` holds the version of the program that made the plan, its system and architecture as `os_arch`, and the SHA-256 of that copy. The run uses that version, and ritueel refuses to run the plan with another one. This is what would let an offline system, which is not built, keep several versions on the [USB stick](/reference/bundle/#on-the-stick).

That the plan lists the wanted files it used by digest, what it applies and what it leaves out with the reason is decided (0005 rule 7). The members are `wanted`, `applies` (each an object and a change) and `leaves_out` (each an object and a reason as text).

The plan of an adoption of a person's own key ([the plan of an adoption](/reference/personal-openpgp/#the-plan-of-an-adoption)) has `version`, `ceremony`, `command`, `made_at`, `ritueel`, `ceremony_time`, `wanted`, `applies`, `leaves_out`, `root`, `signatures` and `trust_sequence`, and one more member, `adoption`: the public facts of the key, each user ID with its action (`keep`, `add` or `retire`), the subkeys, the counts of what stays and of what is left out, the reasons of the key revocations, and the names of the files a run writes. It has `last_record_sha256` only in a bundle that holds a closing record: the closing record that ends the history, which the record of the adoption then follows. The first plan of a bundle has none. It has no `arguments`, `inputs`, `base_sequence`, `births` or `touches`, because an adoption makes no key and signs with a key file; its `trust_sequence` is 1. The plan holds public facts only. Of the exported file it holds the SHA-256 and nothing else. Each of its `signatures` has a `tbs_sha256`. The `subject` of a signature on a user ID is the label, a slash and `user-id-` with the place of the user ID in `adoption.user_ids`, from 1.

The plan of a later ceremony, which adds subkeys to that key ([adding a subkey](/reference/personal-openpgp/#adding-a-subkey-made-elsewhere)), has the same members with these differences. `last_record_sha256` is always there. `inputs` lists the two files of each request, and `base_sequence` is the newest trust set that a completed ceremony wrote. In place of `adoption` it has `bindings`: the label, fingerprint and algorithm of the key, its `end` before the ceremony, the digest of the certificate that the subkeys are added to (`certificate_sha256`), `subkeys`, and the names of the files a run writes. When the ceremony extends the key, `bindings` also has `extension`: `{ "end", "user_ids" }`, the new end and the user IDs that the key signs again. The `signatures` then begin with a `primary-self-signature` for each of them, and for the direct-key signature when the key has one. The `subject` of the first kind is the label, a slash and `user-id-` with the place in `user_ids`, from 1; that of the second is the label. Each has a `content`, what the signature says, as in the plan of an adoption. When a published key on a root card signs, the new end is 00:00 UTC of the day 36 months after the ceremony, the root card makes each signature of the extension with a touch of its own before it signs for the subkeys, and the next trust set holds the certificate with those signatures. The same holds for the `extension` of `encryption_key`. Each member of `subkeys` is `{ "delegation", "request", "store", "card", "firmware", "touch", "touch_wanted", "unread_extensions", "capability", "fingerprint", "created", "ends" }`. `firmware` and `touch` are what the attestation of the card says (`touch` is `off`, `on`, `on, fixed`, `cached` or `cached, fixed`); they are there for the store `openpgp-card` only. `touch_wanted` is the delegation's `touch`, which `touch` was held to; it is left out when the delegation has none. `unread_extensions` names the extensions of the attestation that ritueel does not know; it is left out when there are none. `wanted` also lists the card file that each delegation names, so a plan is stale when that file changes. `applies` has the change `bind-subkey` with the object `delegations/<name>` for each, and `signatures` has the `subkey-binding` of each, with `subject` the stem of the request, `not_before`, `not_after` and `tbs_sha256`.

The plan of a later ceremony in which a card makes a key has these differences ([the plan](/reference/personal-openpgp/#the-plan-of-a-key-that-a-card-makes)):

- Its subkey in `bindings.subkeys` has no `fingerprint` and nothing that an attestation says (`firmware`, `touch`, `touch_wanted`, `unread_extensions`); its `store` is `openpgp-card` and its `request` is the name of the delegation.
- `bindings` has `card_serial`, the serial of the one card, with no leading zeros. `writes` names the two files of each request that the run makes, before the trust set.
- `wanted` lists the card file. `inputs` is absent when no request stands.
- `births` has one entry for each such subkey, in the same order: `label` (the primary's), `purpose` (`openpgp-sign` or `openpgp-authenticate`), `store`, `place` (the serial, a slash, `signature` or `authentication`), `algorithm` (`ECDSA P-384`), `creation_time` (the ceremony time) and `touch` (`on`, `off` or `cached`).
- A birth may have `destroys`, a list of `{ "ceremony", "public_key_sha256" }`: keys of closed attempts that were never bound. It may have `unjournaled`, a list of closed attempts that planned a birth here and have no line.
- `touches` is the number of births with `touch` `on` or `cached`; it is absent when that is 0.
- `signatures` begins with a `subkey-back-signature` for each birth, before those of an extension. It has `derived` true, no `key`, no `not_after` and no `tbs_sha256`. The `subkey-binding` of such a subkey has `derived` true and no `tbs_sha256`.

A plan that adds subkeys uses the change word `bind-subkey` and the member `bindings`. The plan has no member `requests`; the [ceremony record](/reference/ceremony-record/#the-requests) of such a ceremony has one.

Each member of `signatures`:

| Member | Meaning |
|---|---|
| `n` | Its place in the order, from 1. |
| `kind` | `intermediate-certificate`, `subkey-binding`, `subkey-revocation` (the revocation of a subkey: of a lost card, or one that the person named), `subkey-back-signature` (by a key that the ceremony makes, one for each primary that accepts it), `root-certificate`, `primary-self-signature` (also each self-signature of a user ID and the direct-key signature of an adopted key), `primary-revocation` (at the birth of an OpenPGP primary, and again by `apply` for the reasons in the wanted root file; one for each reason, with a `reason` member: 0007 rules 21 and 23), `user-id-revocation` (the revocation of a user ID that an adoption retires, with a `reason` member: record 0008, rule 16), `root-removal` (the removal authorisation, at the birth of a root key: 0007 rule 22), `cross-certificate` and `openpgp-vouch` (when a key is added: 0007 rule 7), `root-list`, and from M4 `crl` and `ssh-ca-key-list`. |
| `key` | The fingerprint of the signing key: the root key's X.509 key or its OpenPGP primary. |
| `subject` | What is signed for: the request's stem, or the root key's label for its own certificate, self-signature, revocation, CRL and SSH CA key list. A vouch and a cross-certificate have the label that they are for. A root list has the subject `root-list` in every ceremony of a company; the first apply with software test keys writes the label there. |
| `reason` | For `primary-revocation`: `compromised`, `superseded`, `retired` or `no-reason` (0007 rules 21 and 23). For `user-id-revocation`: `no-longer-valid`. |
| `serial` | For a certificate: the serial number, in lower-case hexadecimal, drawn here. |
| `not_before`, `not_after` | For a certificate or a binding: the validity it gives. |
| `tbs_sha256` | The SHA-256 of the exact bytes the key signs: the DER `TBSCertificate`, the OpenPGP data hashed for the signature (RFC 9580, section 5.2.4), the JWS signing input of the root list (one for each root key that signs it) or of the SSH CA key list, or the DER `TBSCertList` of a CRL. |
| `derived` | True for a signature that covers a key born in this ceremony; it has no `tbs_sha256`, and no `key` when the new key signs itself ([below](/reference/ceremony-record/#the-plan)). Absent otherwise. |

`tbs_sha256` is what makes the plan exact: two machines that build the same plan from the same bundle compute the same bytes to sign, and the check of 0005 rule 12 compares each artifact with it.

**A key that is born in the ceremony is the exception** (0005 rule 8). The first `apply` and each added root key make keys, and a signature that covers a new key (its root certificate, its primary's self-signature and revocation signatures, a vouching signature, a cross-certificate, the root list that holds its pin) cannot have its bytes fixed before the key exists. The plan lists such a signature with `derived` set to true and without `tbs_sha256` (and without `key` when the new key signs itself), and lists the keys to be born in `births`: for each, `{ "label", "purpose", "store", "place", "creation_time" }`, where `place` is the card's serial and slot, the Region, or, for a software key, its purpose name such as `x509-root-a`, and `creation_time` is the OpenPGP creation time drawn here. The check of 0005 rule 12 tests every derived artifact against the profile and the key that was born, with code that did not sign it, and the ceremony record carries the digests that the plan could not. For such a key the plan fixes everything else (0005 rule 8): the key store, the serial and slot or the Region, the algorithm, the OpenPGP creation time, the serials, the validity and the touches. The plan of the first `apply` has every signature derived.

### The encryption key of a person

Two ceremonies handle the encryption key (record 0008, rule 10): [the make and the load](/reference/personal-openpgp/#the-encryption-key). Each is one run of `apply`.

**The make** has one change, `make-encryption-key`, with the object `<root name>/encryption`. Its plan has `root`, `base_sequence`, `trust_sequence`, `signatures` and the member `encryption_key`: `{ "label", "fingerprint", "certificate_sha256", "generation", "algorithm", "kdf", "created", "ends", "extension", "writes", "finishes" }`. `fingerprint` is that of the primary. `algorithm` is `ECDH Curve25519` and `kdf` is `SHA-256 AES-128`. `generation` is the `encryption_generation` that the key is made for. `extension` is there only when the ceremony extends the key, and `finishes`, `{ "path", "sha256" }`, only when it finishes the backup of a stopped make. `signatures` holds the `primary-self-signature` entries of an extension, if any, and then one `subkey-binding` with `derived` true. The `subject` of that binding is the label. The plan has no `births`, `touches`, `requests`, `adoption` or `bindings`. The attempt names the root, and `births.jsonl` stays empty. A completed record lists the files of the trust set and one backup, `sealed/encryption/<fingerprint of the subkey>-<first 8 characters of the file's SHA-256>.age`. The closing record of a stopped make may list its backup.

**The load** puts the key on one card. It has one change, `load-encryption-key`, with the object `cards/<name>`. Its plan has the member `card_load`: `{ "card", "serial", "generation", "touch", "key", "replaces" }`. `generation` is that of the set-up of the card, and `touch` is `on` or `cached`. `key` is `{ "fingerprint", "generation", "sealed" }`: the subkey, the generation that it was made for and its backup. `replaces` is there when the card may hold an older key: a list of 1 to 64 such objects, the newest first, each another key than `key`. The card shows which of them it holds, and only the backup of that one is read. The plan has no `root`, `signatures`, `births`, `touches` or `trust_sequence`, and the attempt names no root. Both journals stay empty. The record lists no artifact.

### The revocation of the subkeys of a lost card

This ceremony is made for a bundle with keys born on a root card, and [`revoke --card`](/reference/cli/#revoke-for-a-persons-key) runs it. It has one change `revoke-subkey` for each subkey, with the object `openpgp/<label>` of the main key that bound the subkeys. The plan is made and confirmed in one run and is never run from a folder.

Its plan has `root`, `base_sequence`, `trust_sequence`, `touches`, `signatures` and the member `card_revocation`: `{ "card", "reason", "label", "fingerprint", "certificate_sha256", "published", "root_card", "subkeys", "writes" }`.

- `card` is the serial of the lost card, and `reason` is `compromised` or `superseded`.
- `label`, `fingerprint` and `certificate_sha256` are the main key that revokes, and `published` is the fingerprint of the published key of the trust set.
- `root_card` is there when the published key revokes, or the key that [a new pair of main keys](/reference/personal-openpgp/#a-new-pair-of-main-keys) replaces. Without it the adopted key revokes, with its key file. The plan of a replaced key has `version` 2.
- `subkeys` is a list of `{ "capability", "delegation", "fingerprint" }`, in the order of the signatures.
- `signatures` has a `subkey-revocation` for each, with `subject` the fingerprint of the subkey, `key`, `sig_type` 40, `not_before` and `tbs_sha256`.
- `touches` is the number of signatures when a root card signs, and is left out otherwise.
- `wanted` lists `ritueel.yaml` alone. The plan has no `births`, `requests`, `inputs` or `leaves_out`.

A completed record lists the files of the next trust set, and its root is the key that revoked. `ritueel check history` holds the set against the one before it. Only the certificate of that key changes, by exactly one revocation of each named subkey with that reason. The digest of each signature packet is the one in `signatures.jsonl` and in the record. The card's serial and the delegations are what the plan says; the certificates do not hold them. A record with `revoke-subkey` whose plan has neither `card_revocation` nor `subkey_changes` is read as before.

### Adding and ending day-to-day keys

[`revoke --mine`, `--lost` and `--unused`](/reference/cli/#add-and-end-day-to-day-keys-that-you-name) run this ceremony. It adds subkeys that the main key bound long ago and that only a copy on a server has. It ends subkeys as the ceremony above does. The person names each subkey ([record 0021](../decisions/0021-ritueel-shows-where-a-public-key-is.md), rules 11 to 13). One plan adds up to 64 subkeys of one main key and ends up to 64 of them, and it does at least one of the two. It can end a subkey that it adds.

Its plan has `version` 2, and `subkey_changes` in place of `card_revocation`: `{ "label", "fingerprint", "certificate_sha256", "published", "root_card", "added", "ended", "leaves_without", "writes" }`.

- `label`, `fingerprint`, `certificate_sha256`, `published` and `writes` are as in `card_revocation`. `root_card` is there when the published key, or the key that a new pair replaces, ends a subkey.
- `added` is a list of `{ "fingerprint", "capabilities", "ends", "revoked", "packets_sha256" }`, in the order in which they go into the certificate. It is left out when the plan adds none.
- `ends` is the time when an added subkey ends by itself, left out when it has none. `revoked` is `true` for one that the main key ended already, and is left out otherwise.
- `packets_sha256` is the SHA-256 of the bytes that go into the certificate: the subkey packet, and after it the signatures of the main key on it.
- `ended` is a list of `{ "fingerprint", "reason", "capabilities", "delegation", "card" }`, in the order of the certificate. It is left out when the plan ends none.
- `reason` is `compromised` or `superseded`.
- `capabilities` are some of `certify`, `sign`, `encrypt` and `authenticate`, in this order. It is left out when the key names none.
- `delegation` and `card` are the names of the wanted files that the key was made for. They are left out when no ceremony of the bundle made the key.
- `leaves_without` are those of `sign`, `encrypt` and `authenticate` for which the main key has no valid subkey after the ceremony. It is left out when there are none.

The plan holds no serial of a day-to-day card. For the ended subkeys the rest is as above: the changes, the signatures, the touches, the record and what `ritueel check history` holds.

An added subkey is one change `add-subkey`, with the object `openpgp/<label>`, before the changes `revoke-subkey`. Nothing is signed for it. A plan that only adds has no `signatures` and no `touches`, and no card and no key file is opened. `signatures.jsonl` stays empty, the record has no `signatures`, and `limit_shown` is `false`. The `root` is still that of the main key. `ritueel check history` finds the bytes of `packets_sha256` in the certificate of that main key, at the end of what it held before. A record with `add-subkey` has `version` 2. One that only ends keeps `version` 1.

### The plan digest and the confirmation

The **plan digest** is the SHA-256 of the bytes of the plan file, shown as 64 lower-case hexadecimal digits.

- **A person** sees the plan in words and its digest, and types **the first eight characters** of the digest, and nothing more. ritueel compares them with the digest's first eight, without regard to case. A key press is not accepted (0005 rule 9). The typed line is read only when standard input is a terminal: a line that comes through a pipe is not a person, so without `--confirm` and without a terminal the confirmation is refused and nothing is read.
- **A script** passes `--confirm DIGEST` with all 64 digits, which it can only have by reading the plan ritueel wrote (`--plan-only --output json` prints it, see [Commands](/reference/cli/#machine-readable-output)).
- **A wrong or missing confirmation is refused before the attempt is written** (exit code 5). Nothing is signed and no attempt is written.

**The yes in the window.** The engine can also ask in a window of ritueel ([record 0018](../decisions/0018-ritueel-is-used-wholly-in-its-app-or-on-the-command-line.md), rule 7). The command `ritueel app` opens that window.

- **A plan that signs** needs a typed name: the name of the root, the person or the project. When the page cannot show that name, the person types the e-mail address of the key ([record 0029](../decisions/0029-the-e-mail-address-as-the-yes.md)). It is the address in `ritueel.yaml`.
- **A step that signs nothing** needs one press of a button. These are the set-up of a card, the load of a card, the adoption of a root card, the answer to a request for card secrets, and `close`. A plan that only adds day-to-day keys signs nothing too, but it changes your public key, so it needs the typed name.
- **The yes is for what was shown.** The window hands back the whole plan digest. ritueel then reads the plan, its copies, the wanted files, `ritueel.yaml`, the requests, the root files, the sealed files, the history and the trust sets again. When one of them changed, came or went since the plan was shown, ritueel refuses with the reason code `bundle-changed` (exit code 3). Nothing is written.
- The ceremony record says which of the three it was, in [`confirmation`](/reference/ceremony-record/#the-record). Such a record has version `2`.

`ritueel apply PLAN` executes a plan made earlier (it asks for the first eight characters of the digest; `--confirm DIGEST` is the flag for scripts: 0005 rule 13). **A plan is bound to the state it was made against:** ritueel refuses it with the reason code `plan-stale` (exit code 3) when the newest trust sequence is no longer `base_sequence`, the end of the history is no longer `last_record_sha256`, or any file of `inputs` has another digest. A plan is also stale when a record was written after it was made, a closing record too. The stick carries no wanted files (0005 rule 30), so on a stick only the end of the history and the trust sequence can be compared. A confirmation never replaces a touch.

A saved plan is refused with exit code 3, before anything is written, for these reasons. `plan-stale` is the one above. `plan-version` is a plan that another copy of ritueel made: the version, the system and architecture, or the digest of the program that runs is not the one in the member `ritueel` of the plan. `plan-used` is a plan whose folder already holds an attempt or a ceremony record, so the plan was started or run, and ritueel does not run it again. `clock-behind` is a clock that shows a time before the plan's `ceremony_time`, because every signature would carry a time that has not come. A saved plan of an adoption is also refused as `plan-too-old` (more than 24 hours old), `plan-differs` (the plan is not the one that the exported file and the wanted files give), `wanted-changed` (a wanted file is not the copy that the plan lists), `expiry-passed` and `export-changed` (the exported file is not the one that the plan was made from) ([running a plan](/reference/personal-openpgp/#running-a-plan)). A saved plan that adds subkeys is refused as `plan-too-old`, `plan-differs` and `wanted-changed` in the same way ([adding a subkey](/reference/personal-openpgp/#adding-a-subkey-made-elsewhere)).

:::note[Proposed]
What `apply PLAN` does when a wanted file changed after the plan was made, and an age limit of a plan, are not decided ([#142](https://github.com/truvity/ritueel/issues/142)). A flag `--only` that a script must pass to confirm is not decided either ([#143](https://github.com/truvity/ritueel/issues/143)). None of the three is a rule.
:::

### Declining

A person who has read the plan may **decline** a request instead of confirming: by typing `decline` at the confirmation prompt, then a reason, or with `--decline REASON` and `apply PLAN` from a script (the flag name is proposed on [the commands page](/reference/cli/#commands)). Declining is a deliberate act and is recorded: ritueel writes the answer `<stem>.result.json` beside the request in `requests/<stem>/` with `outcome` `refused` and the code `declined` ([the contract's check 10](/reference/hand-off-contract/#what-the-certifier-checks)), and a ceremony record with `outcome` `declined` that holds the reason. No attempt is written and nothing is signed; the exit code is 3. A wrong or missing confirmation is not a decline: it writes nothing and exits 5.

## The plan of a card set-up

A [card set-up](/reference/cards/#setting-up-the-admin-pin) sets a card's Admin PIN and signs nothing. Its plan, record and history differ from those above in these ways. The version stays `1`, because no version is released yet.

- `applies` is `[{"change":"set-card-secret","object":"cards/NAME"}]`, and `wanted` lists `ritueel.yaml` and the card file.
- The plan has `card_setup`: `{ "card", "serial", "generation", "secrets": ["openpgp-admin-pin"], "finishes" }`. `finishes`, `{ "path", "sha256" }`, is there only when the run finishes a stopped set-up. The generation is recorded here and nowhere else.
- It has no `root`, `signatures`, `births`, `touches` or `trust_sequence`. `trust_sequence` is optional for this plan only.
- Both journals of the run are empty. `ran_on` is `workstation`.
- The record lists the sealed file in `artifacts`, so `check history` judges it with `file-digest` and `file-missing`. A run that finishes a set-up lists the same file.
- A closing record of a stopped set-up lists the sealed file and its digest.
- A new finding, `sealed-unlisted`: a file under `sealed/cards/` that no record lists. It fails with exit code 3. With an open attempt of a set-up it is the notice `unfinished-ceremony` instead.

## The plan of an answer to a request for card secrets

The first bundle [answers a request](/reference/cards/#a-pair-shared-by-bundles) of a second bundle for the secrets of a root card. Built: `apply` makes it.

- `applies` is `[{"change":"answer-card-secrets","object":"cards/NAME"}]`, and it is the only change. `NAME` is the card file of the answering bundle.
- The plan has `card_secrets_answer`: `{ "card", "serial", "for_card", "generation", "source", "request", "writes", "needs" }`. `for_card` and `generation` are the card file name and the generation of the request. `source` is `{ "path", "sha256" }` of the sealed file that is opened, and `request` that of the request. `writes` is the answer beside the request. `needs` is `["source-passphrase", "hand-over-passphrase"]`.
- It has no `root`, `signatures`, `births`, `touches` or `trust_sequence`.
- The record has `card_secrets_answer`: `{ "card", "serial", "request_sha256", "answer_sha256" }`. Its `artifacts` is an empty list, so the answer can be deleted later. It has no `root`, `trust_sequence`, `signatures` or journal digests.
- Neither names the second bundle.

## The plan of the birth of a company's root

Two keys of a company's root are born on two root cards, one label on each ([record 0003](../decisions/0003-root-cards.md), rules 3 and 31). **Built,** and proven with test keys on one card model and firmware ([rehearsals](../research/rehearsals-on-real-cards-2026-12-27.md)); no real ceremony has been held. The steps are in [A company's root on two cards](../guides/company-root-on-two-cards.md).

- The command of a birth is `apply --revocation-dir DIR` at a terminal, or `apply PLAN` with the same flag. It takes `--confirm`, and none of `--key-dir`, `--card-port`, `--passphrase-fd` and `--import`. One or two cards are connected; with one, the run asks for the swaps.
- Only the first birth is planned: every earlier record of the history closes a stopped birth. The trust set takes the next number under `trust/`.
- After the completed birth, `apply` and `apply --plan-only` say `nothing to apply`, while the wanted files name the same company, keys and cards. Other wanted files are refused.
- A [closed birth](#closing-a-stopped-birth-of-a-companys-root) may have left keys on the cards. The plan deletes them first.
- The plan has `births` (the keys of the second label first), `signatures`, `touches` and `trust_sequence`, and no `root`.
- In a signature `key` and `subject` are the label; the root list has the subject `root-list`. The attempt names no `root`.
- A `trust_sequence` above 1 needs `last_record_sha256`, and the member is there when a record comes before the plan.
- `applies` is `{"change":"make-company-key","object":LABEL}` for each of the two labels, in the order of the labels, and no other change.
- The plan has `company_birth`: `{ "name", "release_address", "test", "ends", "keys", "reasons", "writes", "outside_files", "left_behind" }`. `left_behind` is left out when empty. `reasons` is `["compromised", "superseded"]`.
- `name` and `release_address` are those of `ritueel.yaml`. `test` is `true` for a test root, whose words say TEST ONLY.
- `ends` is the end of each certificate and each primary: 36 months after the ceremony time.
- `keys` has one entry for each label: `{ "label", "card", "serial", "row", "slots", "certificate_serial", "certificate_name", "user_id", "rules", "needs", "card_steps", "answer", "request", "half_born" }`.
- `certificate_name` is the X.509 common name and `user_id` the OpenPGP user ID, as they are signed.
- `rules` has for each member of `slots` its `{ "pin_policy", "touch_policy" }`, both `always` ([record 0003](../decisions/0003-root-cards.md), rule 2).
- `row` is 3 to 6: row 2 is that of an adoption. `slots` is `{ "x509_root", "openpgp_primary", "backup_recovery" }`, the first, second and fourth slot of the row. A bundle without recovery keys leaves `backup_recovery` out.
- `needs` is `{ "pin_tries": 3, "pin": "not-factory", "firmware", "row": "empty", "management_key": "from-answer", "otp": "off", "puk": "proven" }`.
- `firmware` is the higher of `5.7.4` and `policy.min_firmware`. The run proves the PUK, and a wrong one costs one of its tries.
- `card_steps` is `check-management-key`; a `delete-half-born-key` for each half-born key; `write-placeholder` and `make-key` for each key; and `prove-recovery-key` with a recovery key.
- `answer` and `request` are `{ "path", "sha256" }` of the files in `requests/card-secrets-CARD/`, where `CARD` is the card file.
- `half_born` names by `x509_root`, `openpgp_primary` or `backup_recovery` a key of a closed birth: `{ "ceremony", "label", "public_key_sha256" }`.
- Both cards take the same `row` at the first birth.
- The record has no member of its own. It lists the `root.json` of both labels, and the recovery files of both or of neither. It has `trust_sequence` and both journal digests.
- The record lists `ca-bundle.pem`, `keyring.gpg`, `root-list.json` and `root-list.jws` of the one trust set of that number.
- Its `revocations` hold `compromised`, `superseded` and `root-removal` for each label, and nothing else.
- With recovery keys in the plan, `writes` also has `roots/<label>/recovery-software-pair.json` for the first label, and `outside_files` ends with `recovery-software.age`. The record lists that file exactly when it lists the recovery files, and under no other label. The run prints the SHA-256 of `recovery-software.age` with those of the other outside files. The record does not list it.
- A birth that takes over a pair made before (`software_recovery_pair` in `ritueel.yaml`, the [label](/reference/recovery-software/#the-label) of the pair) writes no closed file: `outside_files` does not name `recovery-software.age`, and `writes` is the same. No member of the plan says more, and the digest of `ritueel.yaml` in `wanted` binds the label. `apply` needs `--recovery-software FILE`; it opens the file, tests the pair and compares the label before any card is touched and anything is written, and it writes the public record from the opened file. `check history` holds the birth to the copy of `ritueel.yaml` of its ceremony: the member is there exactly when the plan writes no closed file, and the recorded public halves have that label. A version of ritueel that does not know the member refuses the `ritueel.yaml` and the plan.
- With recovery keys in the plan, the record lists both recovery files and, for each label, `roots/<label>/recovery-pair.json`. The journal of births has for each label the line `backup-recovery` and, after it, a line with the purpose `recovery-proven`. Its `place` and digest are those of the key.

### A certificate root

A company's root can be a certificate root only, without a GPG release key ([record 0019](../decisions/0019-a-gpg-key-and-a-certificate-root-are-two-ways.md), rules 1 to 3). `certificate_only: true` in [`ritueel.yaml`](/reference/bundle/#ritueelyaml) asks for it. **Built,** and tried with simulated cards only.

- `company_birth` has `certificate_only`: `true`, and the plan is version `2`. It has no `release_address` and no `reasons`.
- A certificate root can prepare its own two root cards ([record 0019](../decisions/0019-a-gpg-key-and-a-certificate-root-are-two-ways.md), rule 3): a card file without `other_rows` is adopted by this bundle first, one card in each ceremony. An entry of `keys` for such a card has `sealed`, `{ "path", "sha256" }` of the sealed file of that adoption, and no `answer` and no `request`. Its `row` is `2`, and `needs.management_key` is `from-sealed-file`. The birth asks the passphrase of that file, and seals the secrets again under a new passphrase, as for an answer.
- An entry of `keys` has no `user_id`, and `slots` and `rules` have no `openpgp_primary`. `half_born` may name one: the birth then deletes it and makes none.
- There are five signatures: the root certificate and the removal authorisation of each label, and the root list. Before them the person compares the SHA-256 of each public key and types `yes`; there is no fingerprint.
- The record has `certificate_only`: `true` and is version `2`. It lists `ca-bundle.pem`, `root-list.json` and `root-list.jws`, and no `keyring.gpg`. Its `revocations` hold `root-removal` for each label, and nothing else.
- Each [`root.json`](/reference/bundle/#rootjson) has `certificate_only` too.
- The plan of a renewal has `certificate_only`: `true` in `renewal` and is version `2`. It has two `items` and two `signatures`, the root certificate and the root list, `touches` 2, and three files in `writes`. Its `root` has no `openpgp`. The record of the renewal has no member of its own.
- The member is `true` or absent. A bundle that has no GPG half and does not say so is refused, whatever is missing. `check history` holds the plan, the record and both `root.json` to one answer, and a renewal to that of the birth.

### The papers of a company's birth

With recovery keys, and unless the birth takes a pair over, the run also asks for the passphrase of the [pair in software](/reference/recovery-software/) with the other new passphrases. (A birth that takes a pair over asks for the passphrase of that file once, after the hand-over passphrases and before any new one, and none of the new passphrases may be the same.) It is typed twice and is none of the other passphrases of the run. The run makes that pair, tests it and closes its file before the first paper. After the revocation files it writes `recovery-software.age`, reads it back, opens it and tests the pair again.

With recovery keys, the run makes the ML-KEM half of each pair before the attempt and before any card is changed. A wrong paper therefore costs no key.

- Have two sheets of paper and a pen ready for each key. Writing and typing back takes about 10 minutes for each key.
- The [paper](/reference/recovery-paper/) is shown once, on the alternate screen of the terminal. A terminal without one is refused before any question about cards.
- You write two copies by hand and type both back. Each copy is compared with the seed, byte for byte. The word `new` throws the paper away and makes a new one.
- The proof of the recovery key on the card uses the typed seed. The record says `recovery-proven` only after it.
- One copy of each paper goes to each of the two places where the cards are kept.
- No seed and no line of it is in the transcript, a journal, the attempt, an error or the bundle.
- When a run stops after a paper was shown, destroy the sheets of that run. They open nothing, and the next birth makes new ones.

### Closing a stopped birth of a company's root

`close` settles the attempt of a stopped birth at any step of its run. No card or key is looked at.

- Its `artifacts` list the sealed file of each card that stands, and each finished file under `roots/` and in the trust set. `check history` is clean after it.
- Listed files are not trust, and the number of a listed trust set is never used again.
- It refuses, with nothing written, what it cannot list: a sealed file that does not fit its name, a second one of a card, or a file that the plan could not have written. It also refuses revocation material in the bundle, and a `recovery.pub.pem` and `recovery-pair.json` of one label that do not hold one key. One of the two alone is listed.
- It has no list of keys. The transcript says for each card which keys exist or may exist, what the card holds, and which files may stand outside the bundle.
- For a birth with recovery keys, it says to destroy the sheets of that run. It says to delete the `recovery-software.age` that this run wrote into the folder of `--revocation-dir`, if it wrote one, and no other file of that name: it opens nothing. The next birth makes a new pair. For a birth that took a pair over it says instead that the holder's file stays: keep it, the next birth takes it over again.
- Each planned slot of both cards of a closed birth counts, whatever files stand: a file or a journal line may be lost. A slot that holds no key is left as it is, so the plan's `touches` is then an upper bound.
- A birth with no journal line and fewer than two sealed files shows no key. Its slots in another row than the new plan takes go to `left_behind`, and do not refuse the birth.
- A later plan offers such a slot until a completed birth takes it or the journal of a later birth shows its delete. A slot of a person's row is never offered.

## The plan of the birth of a cloud root

**Built,** and tried with a made-up service only. It was never run against the real AWS KMS. The command is `apply --revocation-dir DIR --admin-profile NAME`, or `apply PLAN` with the same flags. `close` reads the plan too, to say what a stopped birth left in [the cloud key service](/reference/kms-root/).

The plan has `version` `2`, so versions 0.1.0 and 0.2.0 refuse it. It applies one change, `make-cloud-key`, with the label as the object. A cloud root has one label, with one key for each purpose; a replica is no second key. The ARNs are not known before the keys are made, so they are in [the journal](#the-lines-of-a-cloud-key) and not in the plan. The member `cloud_birth` has:

| Member | Meaning |
|---|---|
| `certificate_only` | `true` for a [certificate root](#a-certificate-root). Absent otherwise. |
| `label`, `test` | The label of the root, and whether it is a test root. |
| `name`, `release_address` | The company's name and release address. A certificate root has no release address. |
| `ends` | The end of the root certificate and of the OpenPGP primary. |
| `certificate_serial`, `certificate_name` | The serial number and the common name of the root certificate. |
| `user_id` | The user ID of the OpenPGP primary. A certificate root has none. |
| `account`, `region`, `replica_region` | Where the keys are made. |
| `admin_role`, `ceremony_role`, `break_glass_role`, `deletion_role` | The four roles of the key policy, by ARN. |
| `policy_sha256` | The digest of the key policy that each key and each replica gets. |
| `purposes` | The keys in the order in which they are made: `x509-root` and `openpgp-primary`, or `x509-root` alone for a certificate root. |
| `reasons` | The reasons of the revocations that are made. A certificate root has none. |
| `writes`, `outside_files` | The files for the bundle, and the names of the files for the folder of `--revocation-dir`. |

There are no cards, no PIN and no touch. The plan has `births`, `signatures` and `trust_sequence`, and no `touches`. A label whose closed birth wrote files under `roots/<label>/` is refused with `birth-stopped`: give the new root another label.

**The run** needs two sessions: one of the admin role, which makes and reads the keys, and one of the ceremony role, which signs. It looks at both before it asks for a key, and runs [the checks](/reference/kms-root/#the-checks) of every key before the first signature. Before it asks for a key, it looks whether the folders of the bundle take a file. Before the first signature it makes the record once as a trial. When the record could not be written at the end, the run stops and nothing is signed. The confirmation of the plan is the one question. A stop leaves an open attempt, which `close` settles; the keys that were made stay in the account, and `close` names them.

**The record** has `version` `2` and the member `cloud_root`:

| Member | Meaning |
|---|---|
| `role_session` | The session of the ceremony role that signed: its ARN with the session name, and never a credential. |
| `keys` | One entry for each purpose: `purpose`, `key_arn`, `replica_arn`, `policy_sha256` and `replica_policy_sha256`. |

It lists the `root.json` and the [evidence files](/reference/kms-root/#evidence-files) of the label, and the files of one trust set. `check history` holds the record, the journal, the evidence files, the `root.json` and the trust set to each other and to the plan. It asks the service nothing.

## The plan of a signing key in AWS KMS

**Built** for [a key for software](/reference/bundle/#a-signing-key-in-aws-kms), and tried with simulated cards and a made-up service only. It was never run against the real AWS KMS.

It is the plan of a ceremony that adds a subkey, with `bindings` and one change `bind-subkey`, and it has the member `cloud_signing_key`. Its `version` is `2`. One ceremony makes one such key and binds nothing else. The subkey in `bindings.subkeys` has the store `aws-kms` and no `card`.

| Member of `cloud_signing_key` | Meaning |
|---|---|
| `account`, `region` | Where the key is. |
| `admin_role`, `signing_role`, `deletion_role` | The three roles of the key policy, by ARN. |
| `policy_sha256` | The digest of the text of the final key policy, as ritueel writes it. |
| `key_arn` | The key that a stopped ceremony made and whose request stands. Absent when this ceremony makes the key. |

When the ceremony makes the key, `births` has one entry with the purpose `openpgp-sign` and the store `aws-kms`. Its `place` is the account and the Region, and it has no `touch`. `signatures` begins with the `subkey-back-signature`, which the new key makes itself. The `subkey-binding` follows, with one touch of the root card.

**The run** makes the key, has it sign the back signature, writes the final key policy, waits until AWS KMS has refused the admin role several times in a row, reads the key, its policy and its tags, and writes the two files of the request into `requests/<name>/`. Only then does the root card sign. A stop leaves an open attempt, which `close` settles:

- When the request stands, the next `apply` binds that key, and no other key is made. It does so only for a key that a closed attempt of this history made: the plan of that attempt has the same entry, account, Region and roles and no `key_arn`, its journal of births ends with this ARN and this public key, and its ceremony time is the creation time of the subkey.
- When it does not stand, that key is never used. `close` names it, or says what to look for in the account when its name is not known. The next `apply` makes another key.

**The record** has `version` `2` and the member `cloud_signing_key`, what the ceremony read right before the main key signed:

| Member | Meaning |
|---|---|
| `role_session` | The session of the admin role: its ARN with the session name, and never a credential. |
| `key_arn` | The key. |
| `policy_sha256` | The digest of the text of its key policy, as AWS returned it. |

The two digests of a key policy may differ, and that is no fault. The one in the plan is of the text that ritueel writes. The one in the record is of the text that AWS returned, and AWS does not promise to return the same bytes. ritueel compares what the two texts say before the main key signs. `check history` compares neither digest with the other.

`check history` holds the record to the plan, to the journal, to the evidence of the request and to the subkey in the certificate: the public key is the same in all of them. It asks the service nothing. When the plan has a `key_arn`, no key was made: `births_sha256`, when present, is the digest of an empty journal, and the record that closed the attempt which made the key must stand before it in the chain. The name of a folder does not count for that. This does not show whether that attempt took place: [somebody who can write the history can write one](/reference/bundle/#a-signing-key-in-aws-kms).

## An added root key

*Built for a company's root on root cards, and tested with test keys on simulated cards only. No release has it yet. `apply` plans it and runs it, `check history` judges it, and `close` settles a stopped one. [The end of the key that was replaced](#the-end-of-a-root-key) is a ceremony of its own.*

This ceremony adds one root key beside those that a company has ([Adding a root key](/reference/transitions/#adding-a-root-key)). It is a change of the root keys, so it runs alone ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 9): no key that was there gets a new certificate or a new end, and nothing is ended. The new key is made on a card of its own, as at the birth.

`apply` offers it last. A request for an intermediate that waits, and a renewal that is due, come first. One ceremony adds one key. The secrets of the new card come as at the birth: from the answer of the bundle that adopted the card or, for a [certificate root](#a-certificate-root), from the sealed file of a card that this bundle adopted.

**The run** needs the card of every root key and the new card, one after the other. The first line of the plan names them. Each old card proves its keys and its PIN first, and nothing on it changes. Then the new card makes its keys, and the person compares them and types `yes`. After that the old cards and the new one sign, in the order of the table below. A card that is not there is refused with `root-absent`: when it is lost, revoke its key first. A label that a root key had before is refused with `root-returns`.

**The plan** is of version 2. It has one entry in `applies`, the change `add-company-key` with the new label as its object, and no `root`, because several keys sign. It has `root_reason` when the key that vouches is not on the card of the year. The member `company_add` holds the rest:

| Member | Meaning |
|---|---|
| `certificate_only` | `true` for a certificate root, and absent for every other root. |
| `name`, `release_address`, `test` | As the certificates and the primaries that the company has. A certificate root has no `release_address`. |
| `store` | `piv`, the only store yet. |
| `ends` | The end of the new root certificate and of the new primary. |
| `previous_set` | The trust set that the ceremony starts from. |
| `key` | What is born, as one of the `keys` of [a company's birth](/reference/ceremony-record/#the-plan-of-the-birth-of-a-companys-root). |
| `signers` | The root keys that the company has, in label order: `label`, `x509`, `openpgp`, `store`, `card`, `card_serial` and `row`. A signer of a certificate root has no `openpgp`. |
| `vouched_by`, `cross_serial` | The label of the signer that vouches, and the serial of its cross-certificate. |
| `vouch_ends`, `crl_ends` | The end of the two vouches, and the `nextUpdate` of the CRL. |
| `replaces`, `overlap_until` | The signer that the new key is to replace, and the day, in UTC, on which the holder wants that done. Both or neither. |
| `left_behind` | Keys that closed ceremonies may have left on cards that this one does not use, as at the birth. Absent when there is none. |
| `reasons` | `compromised` and `superseded`, the reasons of the new revocation signatures. Absent for a certificate root. |
| `writes`, `outside_files` | The files that the run writes into the bundle, and the names of those that go to a folder apart. |

**The signatures** are made in this order, each with one touch. `key` is the label that signs. `subject` is the same label. For the two vouches it is the new label, and the root list has the subject `root-list`.

| Signatures | Signed by |
|---|---|
| `primary-self-signature`, `primary-revocation` for each reason, `root-certificate`, `root-removal` | The new key. |
| `openpgp-vouch`, `cross-certificate`, `crl` | The key that vouches. |
| `root-list`, once for each key, in label order | Every key that was there, and the new key. |

The root list is last, so no host can take the new key before all else is made. The new key signs no CRL here: a root key on a card may be without one ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 55).

When another old key has a CRL already, or must revoke [a cross-certificate](/reference/crl/#when-a-root-key-signs-its-crl), it signs its next one too: one more `crl`, right before its `root-list`.

**The trust set** has the four files of every set of a company, the two files under `vouches/`, and `crl-<label>.pem` of the key that vouches. The CRLs of the other old keys and the vouches of the set before that have not ended stand beside them.

**The record** is of version 2 and lists `roots/<label>/root.json` of the new key and of no other. That `root.json` is of version 2 too.

**In a certificate root** the new key has no GPG half. The record and the `root.json` have `certificate_only`: `true`, as the plan has. `primary-self-signature`, `primary-revocation` and `openpgp-vouch` are not made. So the new key signs `root-certificate` and `root-removal`, and the one vouch is the cross-certificate. In the `root.json`, `vouches` holds `x509_sha256` alone. The trust set has no `keyring.gpg` and one file under `vouches/`. One file goes to the folder apart: the removal authorisation.

### What `check history` holds of an added root key

- The record applies what its plan applies, and has the `trust_sequence`, the `root_reason` and the `overlap_until` of the plan. Its signatures are those of the table, in that order, and those of its journal.
- The new key is held to its `root.json`, its sealed file and its lines in the journal of births, as at [a company's birth](/reference/ceremony-record/#the-plan-of-the-birth-of-a-companys-root). The `root.json` names the key that vouched and the digests of both vouch files.
- `signers` are the keys of the root list before, each with its pin, its fingerprint, its card and its row.
- A host that holds only the list before takes the new list. The new list holds the keys of that list and the new one, and each of them signed it.
- The certificate and the primary of each key that was there are byte for byte as before.
- The two vouches and the CRL are by the key that the plan names, from the `ceremony_time` to the ends of the plan. The CRL revokes the cross-certificates that [the next CRL of its key](/reference/crl/#when-a-root-key-signs-its-crl) must revoke, and nothing else.
- The key that vouches is on the card of the year, or there is a `root_reason`.
- The ceremony counts as a signature of every root key for the card of the year, as a birth does.
- Every CRL of the set before is there. Each old key that has one signed its next one, right before its signature of the root list ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 24). An old key without a CRL gets none, but for the one that vouches and one that must revoke a certificate.
- Every vouch of the set before is there byte for byte until it ends.
- The plan, the record and the `root.json` say `certificate_only` together or not at all, and as the birth of the company did.

A closed one is judged as a closed birth is: its trust set is not trust, holds no other file names than those above, and its number and its label are not used again. When no file of that set stands, nothing carries the number, so the next trust set may have it.

### Closing a stopped adding of a root key

`close` settles it at any step of its run, as it settles [a stopped birth](#closing-a-stopped-birth-of-a-companys-root), and lists what stands: the sealed file of the new card, the files under `roots/` of the new label, and those of the trust set.

- While it is open, no root is read from the bundle. The commands say to finish or close it.
- After the close, the trust set before it is the root again at once. Every host holds that set, and no key in it signed anything away.
- The root list of the stopped run must go to no host. A host that took it waits for a signature of the key that was given up, and refuses each later list.
- When the cross-certificate stands, it is a signed certificate for a key that never became a root key. The closing record lists it, `close` names it, and the next [CRL](/reference/crl/#when-a-root-key-signs-its-crl) of the key that vouched revokes it until it ends. `check history` demands that entry. The OpenPGP vouch has no such list, and ritueel cannot revoke it: a program that has the new key takes it until it ends. `close` names the file and that day. Give the file and the key to nobody.
- When the file of the cross-certificate is damaged, no CRL can list it. `close` says so before you confirm. A copy of the bundle may hold the whole file: put it back first.
- A cross-certificate that was signed but not yet written when the run stopped is not in the bundle, so no CRL can name it. Nobody else has it either.
- Nothing is deleted from the new card. No command deletes the keys that such a run left there yet.
- A trust set that holds a cross-certificate is read only when a completed ceremony lists it, also when the plan is damaged.

## A renewal

A renewal signs what stands again, over the same key, with a later end ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rules 18 and 19). For a person's published key on a root card, for an adopted key in a key directory and for the main keys of [a key for software](/reference/bundle/#a-key-for-software), `apply` finds a due renewal ([what is due](#what-a-renewal-is-due)), plans it and [runs it](#the-run-of-a-renewal), and `check history` judges it ([what it holds](#what-check-history-holds-of-a-renewal)). For a company's root, `apply` does the same ([the renewal of a company's root](#the-renewal-of-a-companys-root)), and `check history` judges it ([what it holds](#what-check-history-holds-of-a-companys-renewal)).

A renewal has one change word, `renew`, in `applies` and in `applied`, and no other change. Each object stands once, and is one of these:

| Object | What is signed again |
|---|---|
| `delegations/<name>` | The binding or certificate of a delegated key. |
| `<root name>/encryption` | The binding of the encryption subkey. |
| `roots/<label>` | The root certificate and the self-signatures of a root key. |
| `vouches/<file>` | The certification of one key by another, by the name of its file. |
| `root-list` | The root list. |

The plan has `root`, `last_record_sha256`, `trust_sequence` and the member `renewal`: `{ "previous_set", "items", "writes" }`.

- `previous_set` is the trust set that the renewal starts from, `trust/<n>-<8>`, with a number below `trust_sequence`.
- `items` is a list of `{ "object", "key", "ends_before", "ends" }`, not empty: the object, the fingerprint of the key that is signed again (40 hexadecimal digits for an OpenPGP key, the SHA-256 of the public key for an X.509 one), and its end before and after. `ends` is after `ends_before`. No pair of `object` and `key` stands twice, the items of one object stand together, and `applies` has one change for each object, in the same order.
- `writes` names the files a run writes, not empty, none twice.

The plan has no `births`, and no member of another kind of ceremony.

### What a renewal is due

This is for a person's bundle and for the bundle of a key for software. The published key on a root card signs, or the adopted key while there is no published one ([below](#a-renewal-under-an-adopted-key)). A renewal is due from 4 months before the end of a binding of a live subkey that signs, authenticates or encrypts, or of the certification of the standby ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 18). For a key for software and for an adopted key, whose key file signs, the end of the main key itself makes a renewal due in the same way. When one is due, what ends within 6 months is renewed in the same ceremony. A renewed binding or certification ends 13 months after the ceremony. The published key is extended, to 3 years after the ceremony, in the same plan when a new binding would end after it or when it has ended. A person's published key on a root card is extended only when a new subkey needs it ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 15; [record 0008](../decisions/0008-a-persons-own-key.md), rule 30): its own end makes nothing due. The published key of a key for software is extended at each use ([record 0009](../decisions/0009-release-keys-and-the-keyring.md), rule 1): also when its own end is due, and when the new certification of its standby would end after it, because it may have no subkey. So it can be extended with nothing below it due, and then the plan has that one item. An end that has passed is renewed too: the new signature makes the subkey valid again.

A binding is left out, with a reason in `leaves_out`, when no record says for which delegation it was bound (`subkey-not-recorded`), when its card was lost (`lost-card`), or when the wanted files ask for it no more (`delegation-not-wanted`, `encryption-not-wanted`). A standby whose own key has ended is not certified again (`standby-ended`). Only a key that `ritueel` made is renewed with no new request ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 19): the encryption key, and a subkey that signs or authenticates whose public key a birth journal of a completed ceremony holds. Any other such subkey, also when its delegation names a card, was made elsewhere and is left out (`request-needed`): its maker has to send a new request, and this version cannot take that request for a renewal yet. A subkey that is left out holds up no other renewal, and alone it makes nothing due. A renewal is a ceremony of its own. A missing standby and a takeover go before it. A due renewal goes before a new subkey and a new encryption key, which the same root card signs: the next `apply` does them. A step that needs no root card (the set-up or load of a card, the adoption of a root card, an answer for card secrets) goes before the renewal while every due end is more than one month away; from then on, and once an end has passed, the renewal goes first. The same holds for the end of a main key that is due by itself, but while it is the only thing due, a ceremony that binds or makes a key goes first, since that ceremony extends the key.

### A renewal under an adopted key

While no published key is born, the adopted key signs, with its key file: `apply --key-dir DIR`. The same rules say what is due, with these differences:

- Below the key, only what a ceremony of this bundle bound is renewed. A subkey that the key had when it was adopted stays as it is. The key itself is due by its own end, also when this bundle bound nothing.
- `root` of the plan has the store `software`, `touches` is 0 and no card is named. The passphrase of the key file is asked once.
- The adopted key is extended when a new binding would end after it, when its own end is due or when it has ended. The new end is `valid_until` of the root file when that day is late enough, and else the shortest whole day that is.
- The trust set is the certificate and its armoured form.
- A plan that signs the key itself says that [ritueel does not know of changes made to the key in another program](/reference/personal-openpgp/#changes-made-in-another-program).
- A renewal that is due and cannot run, because the key file is far away or lost, goes before other steps all the same once an end is near. The refusal for the missing key directory or key file then says what to do: bring the key directory, or take the wanted file of what ends out of the bundle, and it names the file.

Once a published key is born, it is that key that renews, and nothing under the adopted key is renewed any more. This is tested with simulated cards only.

### The run of a renewal

This is the run with a root card.

`apply` checks the bundle and the plan again, asks for the digest, opens the root card that the plan names, checks its key and attestation, asks for its PIN and writes `attempt.json`. It then signs in the order of the plan: the extension of the key, if any, the bindings, and the certification of the standby. It says before each touch which one it is and the first characters of the digest of the bytes, and journals each signature before it asks for the next one. It opens no day-to-day card and no backup. Before anything public is written, the program reads the new certificates and the vouch file again, compares them with the plan and judges the bundle as `check history` would. Then it writes the next trust set, the transcript and, last, the record.

A run that stops made no key and changed nothing on a card. `close` settles it, and the next `apply` makes a new plan that asks for every touch again.

The record has `trust_sequence`, at least 2, and no `revocations` or `overlap_until`. Its `births_sha256`, when present, is the digest of an empty journal. It has [`requests`](/reference/ceremony-record/#the-requests) only for an outside requester: at most one for each `delegations/<name>` of `applied`, in the same order. The member `delegation` of a request names that delegation when the stem is another, as it is for a second request for one delegation: nothing under `requests/` is overwritten.

### The visit of the standby's card

The standby key ends 36 months after its birth, and only its own card can extend it ([record 0008](../decisions/0008-a-persons-own-key.md), rule 39). The same holds for the standby of [a key for software](/reference/bundle/#a-key-for-software). `apply --with CARD`, where `CARD` is the name of that card's file, plans a renewal whose one item is `roots/<label>` of the standby: its card signs a new self-signature of every live user ID over the same key, and the new end is 36 months after the ceremony. The plan has the format of any renewal, with the standby as its `root`. A plain `apply` never plans it, so it stands in the way of no other step.

It may be asked at any time while the standby is not revoked, as long as the new end is later than the present one. A standby that has ended is extended too. When a renewal under the published key is due, the visit still plans the standby alone, and `leaves_out` says so (`object` `renewal`, `renewal-due`).

The run is that of a renewal with the standby's card alone: its key and attestation are checked, one PIN, one touch for each signature. The card of the published key is not needed. The new trust set holds the standby's certificate with the signatures added; every other key and every vouch file is as it was. Take its card back to its place afterwards. The certificate of the standby goes to others only if you published it before: `ritueel keys publish --key LABEL` sends it.

### What `check history` holds of a renewal

A completed renewal of a person's bundle is held to its plan and to the trust set before it in the chain of records:

- The record applies what its plan applies, has the root and the `trust_sequence` of the plan, and follows the record that the plan names. Its `signatures`, and the lines of `signatures.jsonl`, are those of the plan, each once.
- It lists the files of one trust set, and no other file: no `root.json`, no sealed file and no new key. `previous_set` is the set before that one.
- The new set holds the same keys and the same vouch files as the previous one. Each certificate is the one before with signatures added, and nothing else changed or removed.
- Each added signature belongs to one item, each item has its signatures, and the added signatures are those of the record. The certificate of a key that no item names is byte for byte the same.
- `ends_before` is the end in the previous set, and `ends`, which is later, is the end that the new signatures give. So no end gets shorter.
- A published or an adopted key renews every form. A standby key renews its own `roots/<label>` only, and a revoked key renews nothing.
- A `root` with the store `software` is a key file. Unless it is a test root, it is a key that was brought along, in a set with no published key on a root card yet; `touches` is 0 and no item is under `vouches/`.
- `delegations/<name>`: an earlier record bound the subkey for that name. The subkey is not revoked, and no card that holds it was lost: a card with a revoked subkey in the previous set, which a revoked card always is.
- `<root name>/encryption`: the subkey encrypts and is not revoked. The rule of the lost card does not apply to it, because one encryption key is on several cards.
- `vouches/<file>`: the certification is of a standby key that is in the previous set and is not revoked, by the key that signs. The new certifications are in the certificate of the standby and in the vouch file.

A closed renewal made no key. A trust set that it wrote is not trust, and its number is not used again. With no set, the number is free.

### The renewal of a company's root

**When it is due.** From 4 months before the first of three ends: of the certificate and of the OpenPGP primary of the card of the year, and of the root list. The root list ends 13 months after it was signed, so it is the yearly clock. An end that has passed is renewed the same way. The wanted files must still ask for what the birth made: another name, release address, test mark, label or card is refused. An unfinished birth comes first.

**The card.** The card of the year signed longest ago; a birth counts for both cards, and a tie goes to the lower label. `apply --with CARD --reason TEXT` names the other card, for example when the card of the year is away. The reason is required then, is recorded as `root_reason`, and is refused for the card of the year. `--with` takes the name of a card file. When the renewal signs [an intermediate](#an-intermediate) and the card of the year has an [end day](/reference/transitions/#retiring-a-root-key), another card signs by itself, and ritueel writes the reason. The other root card is not needed: a card is opened by its serial number.

**A missing request.** A service outside ritueel sends a new request for a renewal ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 19). From four months before the end of an intermediate, while no new request for it stands in `requests/`, a renewal of the company's root stops before anything is signed (`request-missing`). It names each service, and `status` says the same in the information `intermediate-request-missing`. `apply --allow-missing NAME`, once for each, goes on without it. A name that is not missing is refused. An intermediate that has ended, one that only a revoked root key signed, and one whose wanted file was taken out stop nothing. The plan and the record hold the names in `without_requests`, so both are of version `2`. The member stands in the plan and the record of a renewal of a company's root, with or without an intermediate, and in no other.

**The plan** has `root` (both keys of the label, in the store `piv`), `root_reason` when another card than the card of the year signs, `last_record_sha256`, `trust_sequence`, `touches` 3, `signatures` and `renewal`. `renewal` has `previous_set`, three `items` (the certificate, the primary and the root list, each with its end before and after), `writes` (the four files of the next set), `certificate_serial`, `card`, `card_serial` and `row`. Each of the `signatures` has `n`, `kind`, `subject`, `key`, `not_before`, `not_after` and `tbs_sha256`, the SHA-256 of the exact bytes that the signature hashes.

**The run** opens the card by its serial number, reads the two slots of its row and holds them to the newest trust set, asks for the PIN once and proves it before anything is written. It then writes the attempt and signs, each with one touch that it names before: the self-signature of the primary, the root certificate and the root list. It refuses to ask the card for bytes other than the plan's. It writes the next trust set, the transcript and the record, and makes no key. The last words say what to publish: `ca-bundle.pem`, `root-list.json`, `root-list.jws` and `keyring.gpg` of the new set, before the old list ends.

A run that stops is not resumed. `ritueel close` closes its attempt, and `apply` then makes a new plan that asks for all three touches again. A set that the stopped run wrote is listed by the closing record: it is not trust, and its number is not used again.

The renewal of a [certificate root](#a-certificate-root) has two touches and not three, signs no primary, and writes and publishes no `keyring.gpg`.

**With an [added root key](#an-added-root-key)** (`apply` adds one), a renewal of a root on cards does three things more. It is tested on simulated cards only.

- While the added key and the key that it is to replace are both on the root list, the key that renews vouches again for the added key ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 7). It does not when it is the added key itself, or when the certificate of the added key has ended.
- A key that has a CRL signs its next one. So does a key that vouches, and one that must revoke [a cross-certificate](/reference/crl/#when-a-root-key-signs-its-crl).
- Every other CRL, and every vouch that has not ended, is carried on byte for byte.

`renewal` then has `vouches_for`, the label of the added key, and `cross_serial`, the serial of the new cross-certificate: both or neither. `writes` names the CRLs and the vouches of the next set too, by name after the four files. Such a plan is of version `2`. The order of the `signatures` is `primary-self-signature`, `openpgp-vouch`, `root-certificate`, `cross-certificate`, `crl`, `root-list`, each with one touch. When the key signs [an intermediate](#an-intermediate) in the same ceremony, `intermediate-certificate` stands between `root-certificate` and `cross-certificate`. `subject` of the two vouches is the added key. They end 13 months after the ceremony, and the CRL is current for 25 months. `items` stays as it is: a vouch and a CRL are made new, and are no end that moves. Before the question, `apply` shows the public key digest and the fingerprint of the added key.

### The renewal of a cloud root

A root in AWS KMS signs every year with its one label. **Built,** and tried with a made-up service only. The command is `apply`, with a session of the ceremony role. What is due, the files and the objects that are signed are those of a root on cards. These things differ:

- There is no card of the year, no `--with`, no PIN and no touch.
- The `root` of the plan has the store `aws-kms`. In place of `card`, `card_serial` and `row`, `renewal` has the member `cloud`: `account`, `region`, `replica_region`, the four roles, and `keys` as in the record of [the birth](#the-plan-of-the-birth-of-a-cloud-root). The plan has `version` `2`.
- The run reads each key and its replica again and runs [the checks](/reference/kms-root/#the-checks) before it signs. A policy that is not the one of the plan makes the plan stale.
- Before the attempt, the run makes the record once as a trial and looks whether the folders of the bundle take a file. When the record could not be written at the end, the run stops: nothing is signed, and there is no attempt to close. The trial cannot see a disk that gets full later, or a file that changes during the run.
- When the policy of a key or of a replica is not the one that the last ceremony recorded, the plan says so and shows both digests. The person confirms the change with the plan. The entry of the key then also has `policy_before_sha256` or `replica_policy_before_sha256`.
- The record has `version` `2` and the member `cloud_root`, with the session and the keys.

`check history` holds a renewal to the ceremony before it: the same keys, and as digests before the ones that the last record has.

**An intermediate.** A root in AWS KMS signs [an intermediate](#an-intermediate) and its CRL as a root card does. The plan and the record are those of an intermediate, with the differences above. From its first CRL on, every renewal of the root signs the CRL again. The record then also lists `crl-<label>.pem`. **Built,** and tried with a made-up service only.

**A revocation** of the key is refused with `last-root`: the root has one key, so no other key can sign a list without it.

### What `check history` holds of a company's renewal

A renewal of a company's root is signed by one of its two root cards. It renews two objects, `roots/<label>` of that card and `root-list`, with three signatures: the self-signature of the OpenPGP primary, the root certificate and the root list. A completed one is held to its plan, to its journal of signatures and to the trust set before it in the chain of records:

- The record applies what its plan applies, has the `root` (both keys of the label), the `root_reason`, the `without_requests` and the `trust_sequence` of the plan, and follows the record that the plan names. It has no `requests`. Its `signatures`, and the lines of `signatures.jsonl`, are the three of the plan, each once.
- It lists the four files of one trust set, `root-list.json`, `root-list.jws`, `ca-bundle.pem` and `keyring.gpg`, and no other file. `previous_set` is the set before that one.
- The number of the set and the `sequence` of its root list are the `trust_sequence`. The list holds the root keys of the list before it, adds none and drops none, and a host that holds that list takes it. It is signed by the renewing key alone, with the certificate that the key had before, at the `ceremony_time`.
- The new certificate has the subject, the key, the signature algorithm and the extensions of the one before, so also its constraints, and another serial, the `certificate_serial` of the plan. It starts at the `ceremony_time` and ends 36 months later, after the one before.
- The primary of that label gets one self-signature, made at the `ceremony_time`, and ends when the new certificate does. The keyring is otherwise byte for byte the one before, and so is the certificate of the other key.
- The signatures of the files are those that the record names, and `items` of the plan give the ends before and after: of the certificate, of the primary and of the root list.
- The card is the card of the year, the one that signed longest ago: a birth counts for both cards, and a tie goes to the lower label ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 16). A renewal by the other card has a `root_reason`.

For a [certificate root](#a-certificate-root) the same holds without the primary and the keyring: two signatures, and three files.

A closed renewal of a company's root is judged as a closed birth is: a trust set that it wrote is not trust, holds no other file names than those above and the CRLs and the vouches that its plan names, and its number is not used again.

**With a CRL.** A trust set that follows one with a [CRL](/reference/crl/) has the CRL of the same root keys. The key that renews signs its own CRL again, with the entries whose certificates have not ended, the `trust_sequence` as its number and an end 25 months later. That is one signature more, of the kind `crl`, between the root certificate and the root list. The CRL of the other key is byte for byte the one before. `writes` names each CRL after the files of every set. A root key that signed no intermediate, vouched for no key and has no certificate to revoke has no CRL, and its renewal is the one above.

**With the vouches of an added key.** The record lists the files of the vouches too, with the signatures that the plan has for them. The plan vouches for the added key exactly when the overlap asks for it. Every other vouch is byte for byte the one before, until it ends.

### The revocation of a company's root key

[`revoke` for a company's root key](/reference/cli/#revoke-for-a-companys-root-key) has no plan, no attempt and no journal. Its folder `<time>-revoke` holds `transcript.txt` and `record.json`. The record is of version 2, because version 1 has no member for the X.509 half of the key. It has:

| Member | Content |
|---|---|
| `applied` | One change, `revoke-company-key`, with the object `roots/<label>`. |
| `root` | The other key of the company, which signed the new root list. |
| `signatures` | One entry of the kind `crl` when the other key signs its CRL, then one of the kind `root-list`, each with its `signature_sha256`. |
| `artifacts` | The four files of the new trust set, `crl-<label>.pem` of the other key when it signs one, and no other file. |
| `revokes` | `label`, `fingerprint`, `x509_spki_sha256`, `reason`, `revocation_sha256`, `removal_sha256`, `base_set` and `trust_set`. |

The record of a key of a [certificate root](#a-certificate-root) has `certificate_only`. Its `root` has no `openpgp`, its `revokes` has no `fingerprint` and no `revocation_sha256`, and its trust set has no `keyring.gpg`.

`confirmation.by` is `typed`: the person types at a terminal. The two digests are those of the stored files that were used, as the `root.json` of the key holds them. The record holds neither file.

`check history` holds the record to the trust set before it in the chain of records:

- The key and the key that signed are both on the root list before it, and both are keys that the birth of the company made or that were added later.
- The number of the set and the `sequence` of its root list are the `trust_sequence`.
- The new root list is the one before it without the one key. It carries the removal authorisation of that key, with the digest from the birth. The other key alone signed it, and a host that holds the list before it takes it.
- The certificate and the primary of the other key are byte for byte as they were. The CA bundle and the keyring hold nothing of the revoked key.
- The other key signed its next [CRL](/reference/crl/#when-a-root-key-signs-its-crl) when it had one, or when it had vouched for a revoked key or for one whose adding stopped. Its number is the `trust_sequence`, it starts at the `ceremony_time` and ends 25 months later, and the record names its signature. A key without the two has no CRL.
- That CRL revokes each cross-certificate of a revoked key, by the key that signs, that has not ended, with the time and the reason of the revocation of that key. It revokes the certificate of [a stopped adding](#closing-a-stopped-adding-of-a-root-key) too, and nothing else. The serial numbers and the ends are read from the cross-certificates in the earlier trust sets. The CRLs of later ceremonies are held to the same rule.
- The new set has no CRL of the revoked key.

The other key counts as the one that signed last. From then on only its card can renew, and a renewal adds no key, so the revoked key does not come back.

**When two or more keys stay.** *Built, and tested on simulated cards only.* When a root key was added, three keys can be active, and two stay after a revocation. Each key that stays signs the new root list ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 12). The record then differs in three members:

| Member | Content when two or more keys stay |
|---|---|
| `root` | Absent: there is no one key that signed. |
| `signatures` | For each key that stays, in label order: its `crl` when it signs one, then its `root-list`. Each entry has the label in `key`. |
| `artifacts` | The four files of the new trust set, or the three of a certificate root, `crl-<label>.pem` of each key that signs one, and the vouches that are carried on. |

**The vouches.** A vouch by or for the revoked key is not in the new set. A vouch between two keys that stay is there byte for byte, both files of the pair, when its cross-certificate has not ended at the `ceremony_time`. A certificate root has the cross-certificate alone. One that has ended is left out. `check history` demands exactly these files. A record with one signature always has `root`, so each revocation has one written form.

### An intermediate

*Built for a company's root on two root cards, and proven with test keys only. No real ceremony has signed one. Built for [a root in AWS KMS](#the-renewal-of-a-cloud-root) too, and tried there with a made-up service only. A request with a proof is of the store `piv` or `software`. [A plain request](/reference/hand-off-contract/#plain-requests) has no proof. The renewal of an intermediate over the same key is built. Its revocation is not.*

**What is signed.** `apply` signs for a delegation of the type `x509-intermediate` whose first request stands in `requests/<name>/`, with the name of the delegation. A request that renews it stands in a folder with another name, [below](#renewing-an-intermediate). One ceremony signs one intermediate, the first by name of the delegation. A request with a proof passes the nine checks of the [hand-off contract](/reference/hand-off-contract/#what-the-certifier-checks). A plain request is taken only when the delegation says `plain_request: true`, and passes the rules of its own part of the contract. A key that an earlier ceremony signed is signed again only for the same delegation. A root whose certificate, OpenPGP primary or root list has ended signs nothing: its renewal comes first, and `apply` says that the request waits. A renewal that is only due is done by this ceremony, and `apply` says so. When the request is refused then, nothing is renewed: the refusal gives the date by which the renewal is due, and says to take the folder of the request out of the bundle and to run `apply` again.

#### Renewing an intermediate

The service brings a new request for the same key, and a person puts it into a folder of `requests/` that no earlier request has, for example `requests/mesh-2027/`. The delegation and its wanted file stay as they are. ritueel knows the delegation by the key: an earlier ceremony signed it under that name. `apply` signs a certificate over the same key, with 13 months from the ceremony time. It revokes nothing, so the certificate of before stays valid until its own end.

A key that can be copied, a key file or the key of a plain request, is signed at most three years after its first certificate ([record 0002](../decisions/0002-where-a-key-lives.md), rule 15). A key on a card has no such end. An intermediate whose only signer is a revoked root key is certified again in the same way, by the key that stays.

A new key is not a renewal. A folder with a new key and a name that is no delegation is left out, so declare a new delegation with a new name.

**The plan** is `version` `2`. It is the plan of the renewal of the key that signs, because that key extends itself in every ceremony ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 15), with these differences:

- `applies` begins with the change `sign-intermediate`, whose object is `delegations/<name>`. The two changes `renew` follow.
- `signatures` are five, each with one touch of a root card: `primary-self-signature`, `root-certificate`, `intermediate-certificate`, `crl` and `root-list`. The `subject` of `intermediate-certificate` is the name of the request. A [certificate root](#a-certificate-root) has four: it has no primary, so the first is absent.
- `inputs` are the two files of the request, or the one file of a plain request. `leaves_out` names each other delegation and each request without a delegation, with the reason. It is absent when nothing is left out.
- `renewal.writes` names `crl-<label>.pem` of the key that signs, and of each other key that has one.
- `intermediate` has the members below.

| Member of `intermediate` | Meaning |
|---|---|
| `stem` | The name of the request. It is the name of the delegation, or another one for a renewal. |
| `plain` | `true` for a plain request, else absent. |
| `store` | The key store that the proof says. Absent for a plain request. |
| `key` | The SHA-256 of the public key. |
| `subject_key_id` | Only for a plain request: the same key as other programs show it, below. |
| `subject` | The subject that the request asks for, as text. |
| `permitted_uri_hosts`, `permitted_dns_names`, `permitted_ip_ranges` | The limits of the certificate, each when it has some. A range is written as `192.0.2.0/24`; those of a plain request are [in one order](/reference/hand-off-contract/#ranges-of-ip-addresses), and the plan in words adds the first and the last address of each. |
| `excludes_every_ip` | `true` when the certificate excludes every IP address, else absent. |
| `certificates_for` | Only for a plain request: `servers`, `clients` or `both`, from the wanted file. |
| `asked` | Only for a plain request: the extensions that it asks for, below. Absent when there are none. |
| `certificate_serial`, `valid_until` | The serial of the new certificate, and its end, 13 months after the ceremony time. |
| `writes` | The files of the answer in `requests/<stem>/`: `<stem>.cert.pem`, and `<stem>.result.json` when the request has a proof. |

**What a plain request adds to the plan.** Its limits are those of the wanted file. The plan in words says "ritueel cannot check where this key lives." It shows the key in two forms, for the person to compare one of them with what the service shows, before the yes:

- `key` is the SHA-256 of the public key as DER `SubjectPublicKeyInfo`. The words give an `openssl` command that prints it from the copy of the request that the service has.
- `subject_key_id` is the SHA-1 of the point of the key, as 20 pairs of lower-case hexadecimal digits with colons between them. It is what OpenBao 2.7.3 shows under this name, read from two of its answers on 2026-12-30. It is only a name to compare. The key identifier in the certificate is another one, because ritueel makes that from SHA-256.

Each entry of `asked` has the object identifier of an extension in `id`, `critical` when the request marks it so, and in `says` its content in words. `says` is absent for an extension that ritueel does not know. All of it is shown and none of it is copied into the certificate.

**The run** judges the request again. A request, a wanted file, a trust set or a history that changed since the plan starts nothing, and so does a proof that came beside a plain request. It writes the trust set first, then the certificate, the result when there is one, the transcript and the record.

**A stop.** `ritueel close` closes the attempt and lists a trust set that stands, as for a renewal. It names each file of the answer that stands, with its digest. Such a file is no answer, although the root signed it. A person takes it out of the bundle: no ceremony replaces a file, and the next `apply` refuses with `answer-stands` until it is gone.

**The record** is `version` `2`, also when the yes was typed or came from `--confirm`. It is the record of the renewal, and its `applied` is that of the plan. Its `artifacts` also list the CRLs and the files of the answer, and its [`requests`](#the-requests) have one entry of the type `x509-intermediate`.

**What `check history` holds** beside the rules of the renewal: the certificate is signed by the new root certificate, for the key, subject, serial, dates and limits that the plan names; the result file says the same; the request is the files of the plan; the CRL is signed by the root and revokes [the cross-certificates that it must](/reference/crl/#when-a-root-key-signs-its-crl), and nothing else; and a key that is signed again is signed for the same delegation, and a key that can be copied not more than three years after its first certificate. For a plain request there is no result file. The certificate is then held to the plan in full: its purposes, its key usage, `subject_key_id`, and no extension beside the six that ritueel writes. The limits in the record are those of the plan.

## The end of a root key

*Built for a company's root on root cards, and tested on simulated cards only ([the steps](/guides/company-root-on-two-cards/#end-the-old-root-key)). A root in AWS KMS has one key, and it does not end this way.*

This ceremony ends one root key of a company in good order, when its day is over and nothing depends on it any more ([Retiring a root key](/reference/transitions/#retiring-a-root-key)). It is a change of the root keys, so it runs alone ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 9). It makes no key, no certificate and no removal authorisation: a key that ends in good order is not a revoked key (record 0007, rule 12).

**The plan** is of version 2. It has one entry in `applies`, the change `retire-company-key` with the label as its object, and no `root`, because several keys sign. The member `company_retire` holds the rest:

| Member | Meaning |
|---|---|
| `certificate_only` | `true` for a [certificate root](#a-certificate-root), which has no `release_address` and no `openpgp` of its signers. Absent for every other root. |
| `name`, `release_address`, `test` | As the certificates and the primaries that the company has. |
| `previous_set` | The trust set that the ceremony starts from. |
| `label` | The root key that ends. |
| `signers` | The root keys that the company has, the one that ends included, in label order: `label`, `x509`, `openpgp`, `store`, `card`, `card_serial` and `row`. There are at least two. |
| `list_ends` | The end of the next root list. |
| `crl_ends` | The `nextUpdate` of the CRLs that are signed. Present when `writes` names a CRL, and only then: `writes` names the CRL of each key that signs one. |
| `revoked_certificates` | The cross-certificates for the key that ends which these CRLs [revoke](/reference/crl/#when-a-root-key-signs-its-crl): `by`, the label of the key that signed one, its `certificate_serial` in lower-case hexadecimal digits, and `until`, its end. Each stands once, in the order of `by` and then of the serial number. Absent when there is none. |
| `replaced_by`, `overlap_until` | The signer that took the place of the key, and the day that the holder named for it. Neither when the set gets smaller. |
| `retire_on`, `retire_reason` | The day that the holder set instead, and why: 1 to 128 characters of printable ASCII, as in `ritueel.yaml`. Always there when the set gets smaller. |
| `carried` | For each delegation: `object`, `type`, the label `by` which it goes on, the `certificate_serial` of the certificate that this key gave, and `until`, its end, which is 30 days or more after the ceremony. No certificate stands twice for one object. Absent when there is none. |
| `not_seen` | What no program can check, as a list of short codes. This version has one code and always writes it: `machine-trust`. ritueel cannot see which machines still trust only the certificate of the old key. The words of the plan say that as a sentence. |
| `writes` | The files that the run writes into the bundle. |

The day that counts is `retire_on` when it is there, and `overlap_until` otherwise. It is over at the `ceremony_time`, counted in UTC. The day alone ends nothing: the key is active until this ceremony is completed.

**The signatures** are made in label order. Each key that stays and has a CRL, or must revoke a cross-certificate for the key that ends, signs its next CRL, and then the root list. The key that ends signs the root list only. No host takes the list before the last signature.

**The trust set** has the four files of every set of a company, without the key that ended, the CRL of each key that stays and signed one, and the vouch files that still count. A vouch by or for the key that ended is not in it. A vouch between two keys that stay is carried on, byte for byte, until it ends.

**The run** needs a terminal and the card of every signer, one after the other, each with its PIN. The plan is judged again after the yes, so a request, a wanted file or a trust set that changed since the plan starts nothing. Every card is checked before the attempt is written.

**A stop** changes nothing about the key. `ritueel close` closes the attempt and lists a trust set that stands; publish none of it. The next `apply` plans the end again, and every card signs again.

**The record** is of version 2. It lists the files of that trust set and no other. It has no `root`, no `requests`, no `revocations` and no `overlap_until`. For a certificate root it has `certificate_only`: `true`.

### What `check history` holds of the end of a root key

- The record applies what its plan applies, has the `trust_sequence` of the plan, and follows the record that the plan names. Its signatures are those of the plan, in that order, and those of its journal.
- `previous_set` is the set before its own in the chain of records. `signers` are the keys of its root list, each with its pin, its fingerprint, its card and its row. The card file is the one that the ceremony of that key named.
- `name`, `release_address` and `test` are those of the birth of the root.
- A host that holds only the list before takes the new list. The new list holds the keys of that list without the one that ended, at least one, and it names no removal. Every key of the list before signed it, with the certificate that it had.
- The certificate and the primary of each key that stays are byte for byte as before.
- Each CRL is signed again by its key, with the number of the trust set, from the `ceremony_time` to `crl_ends`. It revokes each cross-certificate for the key that ended which its key signed and which has not ended, with the reason `cessationOfOperation`, and holds every entry of the one before that still counts. `revoked_certificates` names exactly the new ones. Every later CRL of that key holds them too, until each certificate has ended. Each vouch file that stays is byte for byte as before.
- The ceremony counts as a signature of every root key for the card of the year, as a birth does.
- `carried` is held to the intermediates that ceremonies before it signed. Each one of the key that ended which was still valid at the `ceremony_time` has an entry, with a certificate of a key that stays over the same key of the service. Each entry names a certificate that a ceremony gave.
- `check history` does not judge again which delegations the wanted files declared.

A closed one is judged as a closed birth is: its trust set is not trust, holds no other file names than the four of every set, and its number is not used again. The key is then as active as before.

## The attempt

| Member | Meaning |
|---|---|
| `version` | `1`. |
| `ceremony` | The ceremony's name. |
| `plan_sha256` | The plan digest. |
| `root` | The label of the root key that signs. Absent in the attempt of a birth of main keys. |
| `started_at` | When the attempt was written. |

`check history` reads the attempt to check its digest and to link an unfinished ceremony. Today it requires only `version`, `ceremony` and `plan_sha256`. The list grows when the writer of the attempt is built.

ritueel writes the file first, and only then makes the first birth or signature (0005 rule 10). On the stick the attempt is a record in the trace area first, and `attempt.json` is made from it, byte for byte, when the ceremony ends (0005 rules 36 to 39). An existing attempt for a plan means its serials may be used: ritueel refuses to run that plan again. An attempt is **resolved** when a ceremony record names its ceremony: the ceremony's own record, or a closing record from `close`. `status` reports every unresolved attempt as **critical** (exit code 12): an attempt with no ceremony record may mean a signature that was made and never recorded.

While an attempt is open, `apply` makes no new plan and runs no plan. A person closes the attempt with `close` first.

### The birth journal

A ceremony that makes keys also creates `births.jsonl`, with the attempt and before the first birth (0005 rule 10). On the stick the file is made from the trace area when the ceremony ends, and its bytes are the same; no member is added to a line, and the number and the chain of a line are in the area only. Before each birth, ritueel writes a record of the act in the area; the file does not carry it (0005 rule 38). After each key exists, and before the next birth begins, ritueel appends one line (0005 rule 10): `{ "at", "label", "purpose", "store", "place", "public_key_sha256" }`, where `place` is as in the plan with the key's ARN for KMS. For an OpenPGP key, `public_key_sha256` is the SHA-256 of its public key as DER `SubjectPublicKeyInfo`. The journal holds no secret. If the run stops, `close` prints it. A main key on a root card is deleted by the next birth, after a confirmation of its own ([the plan](#the-plan)). For any other half-born key, the holder deletes its slot or schedules the key for deletion ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md), rule 10; [record 0004](../decisions/0004-the-cloud-root.md), rule 11). That deleting one slot works on firmware 5.7.4 is tried on a rehearsal card in M1. A card that holds roots is never reset ([record 0003](../decisions/0003-root-cards.md), rule 17). On the stick, `close` also shows a birth that has a record before it in the trace area and no result: the key may exist (0005 rule 38). An attempt is resolved by a ceremony record, as before; the journal is not a second record.

The journal and its lines are built in `internal/ceremony/files` and `internal/ceremony`, with the six members above, all required, and each line in the canonical form of RFC 8785. Only a line of the store `aws-kms` can have a seventh, `step`.

A label may have two lines, one for each purpose: its X.509 key (`x509-root`) and its OpenPGP primary (`openpgp-primary`). A third purpose, `backup-recovery`, for the key of a root card that is no root key, and `recovery-proven`, for the proof of that key, are written only by [a company's birth](#the-plan-of-the-birth-of-a-companys-root), which is not offered yet. A key is born once for each pair of label and purpose, so a second line for the same pair is an error, and the error names the label and the purpose. A journal holds at most 190 lines, the same limit as the journal of signatures: 7 for each of the 26 labels that a trust set can hold, and 8 more. A journal that is longer is not a journal of this program.

### The lines of a cloud key

[The birth of a cloud root](#the-plan-of-the-birth-of-a-cloud-root) writes these lines. A cloud key costs money and has a name before anyone knows its public key. So its journal does not wait for the public key. Each key has four lines in this order, and each is on the disk before the next call to the service:

| `step` | Written | `place` |
|---|---|---|
| `asked` | Right before the service is asked for the key. | The account and the Region. |
| `made` | When the service gave the name. | The ARN of the key. |
| `replicated` | When the replica was made, or may have been. | The ARN of the replica. |
| absent | After the key was read back. | The ARN of the key. |

A line with a `step` has no `public_key_sha256`; the last line has it. A line without the one before it is an error. An `asked` line alone means that a key may exist whose name is not known.

[A signing key](#the-plan-of-a-signing-key-in-aws-kms) has three of these lines, because it has no replica: `asked`, `made` and the last one. Its purpose is `openpgp-sign`, and its label is that of the main key.

### The journal of signatures

A ceremony that signs also creates `signatures.jsonl`, with the attempt and before the first signature (0005 rule 10). The `kind` of a line is one of the kinds of the plan; the lines of an adoption are `primary-self-signature`, `user-id-revocation` and `primary-revocation`, and those of a ceremony that adds subkeys are `subkey-binding`, after `primary-self-signature` when it extends the key. When a card makes a key, a `subkey-back-signature` line by the new key comes first. On the stick it is made from the trace area in the same way, and a record of each signature, written before it is made, stays in the area (0005 rules 38 and 39). After each signature is made, and before the next begins, ritueel appends one line (0005 rule 10). The journal holds no secret. `close` prints it with the birth journal.

A line is `{ "at", "n", "kind", "key", "signature_sha256" }`, all required and none added. `n` is the place in the plan's `signatures`, and the line holds a digest of the signature, not the signature. The file has no `version` member: the plan and the attempt of the same folder carry it. A line is whole when it ends with a newline. A last line without its newline does not parse and counts as not written, but it may mean that a key or a signature exists; so may a missing line, when the run stopped between making it and writing the line.

## The record

The ceremony record is the file `record.json`, written last in its ceremony folder (0006 rule 8). It holds no secret. It says what was done, with which keys, on which key store, what outsiders see and where it ran (0005 rule 3). Its members are the time in UTC, the command, the plan digest, the wanted files and the artifacts with their digests, the keys and key stores, the evidence checked, the policy applied, the slot map version and the confirmation (0006 rule 8). The table gives each.

| Member | Meaning | Required by `check history` |
|---|---|---|
| `version` | The lowest version that can hold the record ([versions](#versions-and-compatibility)): `2` when the yes was given in the window, or when the record says something that version 1 does not know; else `1`. | Yes |
| `ceremony`, `command`, `arguments` | As in the plan. `command` is `apply`, or `close` for a closing record. | `ceremony` and `command`: yes. `arguments`: no. |
| `outcome` | `completed`; `declined` when the person declined the request ([Declining](/reference/ceremony-record/#declining)); or `closed` for a closing record. | Yes |
| `plan_sha256` | The plan digest. Absent in a closing record, which has no plan of its own. | Yes for `apply`. |
| `prev_record_sha256` | The SHA-256 of the ceremony record before it in the chain. Absent in the first ceremony record of the bundle, and only there (0006 rule 8). | The chain walk reads it ([the hash chain](/reference/ceremony-record/#the-hash-chain)). |
| `started_at`, `finished_at` | When the attempt was written, and when the ceremony record was. | No |
| `root`, `root_reason` | As in the plan. Absent in a closing record. | No |
| `without_requests` | Only for a renewal of a company's root that goes on [without a request](/reference/ceremony-record/#the-renewal-of-a-companys-root): the names, in their order, as in the plan. Such a record has version `2`. | No. When the member is there, `check history` holds it to the plan. |
| `overlap_until` | Only for a birth of main keys, and for an [added root key](/reference/ceremony-record/#an-added-root-key) that replaces another: the day the overlap of the two keys ends, as in the plan. | No |
| `no_earlier_key` | Only for a birth of two main keys of a person who had no key before: `true`, as in the plan, and then no `overlap_until`. Such a record has version `2`. Absent otherwise ([with no earlier key](/reference/personal-openpgp/#with-no-earlier-key)). | The history check: no record of the bundle adopted a key, and no other record says the same. |
| `for_software` | Only beside `no_earlier_key`, in the birth of the two main keys of [a key for software](/reference/bundle/#a-key-for-software): `true`, as `for_software` in `main_key_birth` of the plan. Such a record has version `2`. Absent otherwise: the keys are a person's, whatever their user IDs look like. | The history check: the `root.json` of both keys says the same. |
| `slot_map_version` | For a root key on a card: the version of the slot map ([record 0003](../decisions/0003-root-cards.md), rule 4). Absent for a key file or a cloud key. | No |
| `confirmation` | `{ "by", "at" }`: how the yes was given, and when (0005 rule 9, 0018 rule 8). In version 1 `by` is `typed` or `flag`. In version 2 it is `name` (the name was typed), `email` (the e-mail address was typed) or `button`. A record with `button` lists no signature. A record that is version 2 for what it says, and not for its yes, may also have `typed` or `flag`. In any other record a word of the other version is `record-invalid`. In every record a word of neither version is. | In version 2: yes. In version 1: no. `at` is not required; when it is there it is checked. |
| `ran_on` | Where the ceremony ran. Every ceremony record says it (0005 rule 3). `apply` writes `workstation`. The value `offline-system` is not built, nothing writes it, and it is not fixed. Whether a second-device check was declared, and what was compared, is open ([#30](https://github.com/truvity/ritueel/issues/30)). | No |
| `limit_shown` | The first `apply` and an adoption: true, because each prints the [accepted limit](../decisions/0005-a-ceremony-and-where-it-runs.md) (0005 rule 20). | No |
| `requests` | One for each subkey that the ceremony bound, in the order of `applied`, or the one of the intermediate that it signed, [below](/reference/ceremony-record/#the-requests). Only in a completed `apply` that binds subkeys, that signs an intermediate, or that renews with an outside requester ([a renewal](/reference/ceremony-record/#a-renewal), not built). A record that was written before this member was built has none. | No. When the member is there, `check history` checks its shape, and the two files of each request ([the hash chain](/reference/ceremony-record/#the-hash-chain)). |
| `wanted` | The plan's list of wanted files, by digest (0006 rule 8). | Yes for `apply`, and the list is not empty. |
| `applied` | The changes the ceremony applied, as `applies` in the plan. | No |
| `card_secrets_answer` | Only for an [answer to a request for card secrets](/reference/ceremony-record/#the-plan-of-an-answer-to-a-request-for-card-secrets). | Only with that change. |
| `certificate_only` | `true` in the record of the birth of a [certificate root](#a-certificate-root), of a root key that is added to it, and of the revocation or the end of one of its keys, and absent in every other one. | Yes for these four. |
| `cloud_root` | The session and the keys of a [root in AWS KMS](#the-plan-of-the-birth-of-a-cloud-root), in the record of its birth, of its renewal and of an intermediate that it signed. | Yes for these three. |
| `cloud_signing_key` | The session and the key of a [signing key in AWS KMS](#the-plan-of-a-signing-key-in-aws-kms), in the record of the ceremony that bound it. | Yes for that ceremony. |
| `left_out` | The changes the ceremony left out, each with the reason, as `leaves_out` in the plan. | No |
| `signatures` | The plan's list, each with `signature_sha256`: the SHA-256 of the signature made. For an OpenPGP signature it is the SHA-256 of the whole signature packet in binary; for a revocation signature it is also the digest that `revocations` and `root.json` hold. | No |
| `artifacts` | A list of `{ "path", "sha256" }`: every file the ceremony wrote other than the plan, the copies of the wanted files, the attempt, the two journals, the transcript and the ceremony record itself, in path order. The trust set is among them. The attempt and the two journals are not artifacts: each has a member of its own, below. A closing record lists what its stopped ceremony left and no other file ([the hash chain](/reference/ceremony-record/#the-hash-chain)). Such files are a trust set, root files, and the sealed file of a [card set-up](/reference/ceremony-record/#the-plan-of-a-card-set-up) or of a [company's birth](#closing-a-stopped-birth-of-a-companys-root). | Yes |
| `trust_sequence` | As in the plan. | No |
| `transcript_sha256` | The SHA-256 of the transcript. | Yes |
| `attempt_sha256` | The SHA-256 of `attempt.json`. Only in an `apply` record that has an attempt: a declined record has none, because no attempt is written, and a closing record has none, because it names the attempt it closes in `closes.attempt_sha256`. | No. When the member is there, `check history` checks the file against it; when it is absent the file is not checked. |
| `births_sha256` | The SHA-256 of `births.jsonl`. Only in an `apply` record that has a birth journal; for an adoption it is the digest of an empty journal. | No. When the member is there, `check history` checks the file against it; when it is absent the file is not checked. |
| `signatures_sha256` | The SHA-256 of `signatures.jsonl`. Only in a ceremony that signs. | No. When the member is there, `check history` checks the file against it; when it is absent the file is not checked. |
| `advisory_review` | An `apply` that renews: `{ "at", "note" }`, the holder's answer that they reviewed the advisories for the cards, services and algorithms in use, and a short note of what they read. ritueel asks and records; it does not judge the answer ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 20). | No. `at` is not required; when it is there it is checked. |
| `declined` | A declining record only: `{ "stem", "reason" }`, the request declined and the reason the person gave. Such a ceremony record has no `signatures`, and its `artifacts` are the refused answer. | No |
| `closes` | A closing record only: `{ "ceremony", "attempt_sha256", "reason", "births_sha256", "signatures_sha256" }`, the attempt it resolves, its digest, the reason the person gave (at most 200 bytes, valid UTF-8, no control or format character) and its [two journals](/reference/ceremony-record/#the-journals-of-a-closed-attempt). A closing record as `close` writes it has the members `version`, `ceremony`, `command` (`close`), `outcome` (`closed`), `prev_record_sha256`, `finished_at`, `ran_on` (`workstation`), `confirmation`, `artifacts` (an empty list, or what the stopped ceremony left), `transcript_sha256` and `closes`; it has no `root`, `plan_sha256`, `attempt_sha256` or journal digests. | Yes for `close`: `closes.ceremony` and `closes.attempt_sha256`. |
| `revocations` | A ceremony that made revocation material: a list of `{ "label", "reason", "sha256" }`, the digest of each signature packet, and of each removal authorisation with the reason `root-removal`. The material itself is never in the ceremony record (0007 rule 23; [revocation material](/reference/revocation-material/)). `check history` checks the shape of the list: a `label` is one upper-case letter, a `reason` is `compromised`, `superseded`, `retired`, `no-reason` or `root-removal`, a `sha256` is a digest, there are at most 130 entries and no more than one for a label and a reason, and the list is not empty. A list that is malformed, or that is in a record that is not a completed `apply`, is `record-invalid`. | No |

The last column lists the members that `check history` requires today. It requires only what it reads, so a record that lacks another member of the table passes this check. A record that lacks a required member is `record-invalid` (see [the hash chain](/reference/ceremony-record/#the-hash-chain)). The list grows when the writer of the record is built. An optional member is left out when it has no value; an empty text is `record-invalid`, and is not read as an absent member. The member `ceremony` must be the name of the folder that holds the record, and a record whose `ceremony` is another name is `record-invalid`. A closing record is in its own folder, so its `ceremony` is that folder, not the ceremony that `closes.ceremony` names.

### The journals of a closed attempt

`close` writes both `closes.births_sha256` and `closes.signatures_sha256`, and shows them before the confirmation. Each is the SHA-256 of the journal as its file stands at the close. A last line that was cut is part of the bytes. A journal that is not there is written as the word `absent`.

`check history` holds the folder of the closed ceremony to these members. A changed journal is `file-digest`, a removed one is `file-missing`, and one added where the member says `absent` is `file-unlisted`. A record with one of the two members and not the other is `record-invalid`. As with every newest record, only the end of the history that `close` printed shows a change of the newest closing record itself, until a later record names it.

A closing record written before these members holds neither. It stays valid, its journals are not checked, and `check history` says nothing about that. An earlier build of ritueel refuses a record that has them, as `record-invalid` with an unknown member. The record version stays `1`, because these members came before the first version.

The record names the digest of the attempt and of each journal that its ceremony wrote, in the same way as `transcript_sha256`, and `check history` checks each against its file when the record has the member. This is decided. When the writer of the record is built, a completed `apply` record names the attempt in `attempt_sha256` and each journal that its ceremony wrote in `births_sha256` or `signatures_sha256`, and a completed `apply` record that has such a file in its ceremony folder and leaves its member out is `record-invalid`. Until then, a record that leaves a member out leaves that file without a digest: a journal that no record names is not checked by `check history`, and neither is a journal added beside a record that names only some of them. The three members are only in a record of a completed `apply`. A declined record has no attempt and no journals, because no attempt is written and nothing is signed or born, and a closing record has no journals of its own. A record that is not a completed `apply` and holds one of the three members is `record-invalid`.

That the ceremony record lists the wanted files and the artifacts by digest is decided (0006 rule 8; 0005 rule 7). A key's state (active, retired or revoked: 0007 rule 3) is read from the ceremony records and the newest root list; no member holds it. The member `roots_target` is not in version 1: the number of keys wanted is the number in the wanted root file (0007 rule 6).

The record of an adoption of a person's own key has `command` `apply` and `outcome` `completed`, and the members of any `apply` record, among them `applied` (the change `adopt`), `left_out`, `wanted`, `confirmation`, `limit_shown`, `attempt_sha256` and `signatures_sha256`. `births_sha256` is the digest of an empty journal, because no key is born. Its `root` is `{ "label", "store", "openpgp", "copyable" }` with the store `software` and `copyable` true, and has no X.509 member and no `test`. Its `trust_sequence` is 1. Each member of `signatures` has the `signature_sha256` of the signature that was made. Its `artifacts` are three files: `roots/<label>/root.json`, and `<fingerprint>.pgp` and `<fingerprint>.asc` in `trust/1-<8 characters>/`. Its `revocations` has one entry for each reason, `{ "label", "reason", "sha256" }`, with the same digests as `root.json`. The key file and the revocation files are in no record, and the exported file is named nowhere.

The record of a later ceremony that adds subkeys is the same with these differences: `applied` has one change `bind-subkey` for each subkey, `prev_record_sha256` names the record that ended the history when the plan was made, `trust_sequence` is the number that the plan names, `artifacts` are the two files of that trust set and nothing under `roots/`, and there are no `revocations`. When a card made a key, `births_sha256` is the digest of a journal with one line for each birth. The two files of each request in `requests/` are not among the `artifacts`, because the ceremony may not have written them. Their digests are in [`requests`](/reference/ceremony-record/#the-requests).

### The requests

Each member of `requests` holds what the [hand-off contract records](/reference/hand-off-contract/#what-the-certifier-records): `stem`, `type`, `request_sha256`, `proof_sha256`, `store`, `key`, `evidence`, `policy`, `outcome` and `artifacts`. All of these are required, but for a plain request. It is written for a subkey made elsewhere, for one that a card makes, and for an intermediate.

The entry of a plain request has `plain`: `true`, and no `proof_sha256`, `store` or `evidence`, because nothing says where the key lives. Its member `not_run` is `[1, 3, 6, 7, 8]`: the [checks of the contract](/reference/hand-off-contract/#what-the-certifier-checks) that read a proof, and so did not run. Every other entry has neither member.

- `stem` is the name of the request. It is the name of the delegation, but for a renewal. No two entries have one stem.
- `delegation` is the one optional member: the name of the delegation when it is not the stem. Without it the delegation is the stem, and a member that repeats the stem is `record-invalid`. Only the record of [a renewal](/reference/ceremony-record/#a-renewal), and of the [renewal of an intermediate](#renewing-an-intermediate), has it.
- `type` is `openpgp-subkey` or `x509-intermediate`, the two types that a ceremony answers today.
- `request_sha256` is the digest of `requests/<stem>/<stem>.subkey.pgp`, or of `<stem>.csr.pem` for an intermediate, and `proof_sha256` that of `<stem>.proof.json`. They are of the bytes that were checked and bound. Before the record is written, the files are read again, and a file with another digest stops the run.
- `store` is the key store that the proof says, and `key` the OpenPGP fingerprint of the subkey, or the SHA-256 of the public key of the intermediate.
- `evidence` holds what was read from the proof and checked, in the table below. For a key file it is `{ "unprotected": true }`: the key proves nothing about where it lives.
- `policy` is a copy of the policy applied to the request: `{ "policy", "delegation" }`. `policy` is the `policy` block of `ritueel.yaml` ([the bundle](/reference/bundle/#ritueelyaml)). `delegation` holds `type`, `root`, `capability`, `card`, `touch` and `kms_read_roles` of the wanted file of the delegation, each when the file has it. For an intermediate, and only there, it also holds `permitted_uri_hosts`, `permitted_dns_names`, `permitted_ip_ranges`, `plain_request` and `certificates_for`. A `plain_request` that is `false` is left out.
- `outcome` is `issued`.
- `artifacts` are the files of the answer with their digests, as in `result.json`. For an intermediate they are the certificate and the result file, or the certificate alone for a plain request. They are also in the `artifacts` of the record. For a subkey no answer file is written today, so the list is empty.

The entries fit `applied`: one for each change `bind-subkey`, in the same order, each with the name of its delegation, or the one entry of the change `sign-intermediate`. [A renewal](/reference/ceremony-record/#a-renewal) has a rule of its own. Another list is `record-invalid`.

A lost or changed file of a listed request fails `check history`, so every later `apply` and `close` stops, and `status` reports the history as critical and shows no state. The only way on is to put the same bytes back from a copy of the bundle, for example from its git repository. For a key that a card made, the files cannot be made again.

A record from which the member was removed looks like an old record; the digest of the newest record that the person wrote down shows it.

A declining record and a closing record have no `requests` today. A declining record is to hold the refused request, with the `outcome` `refused` and the code `declined`; it is not written yet.

The members of `evidence` for each key store:

| Store | Members | State |
|---|---|---|
| `software` | `unprotected` (`true`), and no other | Built |
| `piv` | `slot`, `serial`, `form_factor` (only when the slot certificate has it), `policy_read` (`true`), `attestation_bundle_version`, `attestation_bundle_sha256`, `firmware`, `pin_policy` and `touch` | Proposed ([#11](https://github.com/truvity/ritueel/issues/11)). `check history` requires only that the object is not empty. |
| `openpgp-card` | `slot` (`signature` or `authentication`), `serial`, `fingerprint` (the same as `key`), `created`, `form_factor` (only when the certificate has it), `unread_extensions` (only when the certificate has extensions that ritueel does not know, with a space between two), `policy_read` (`false`: the attestation holds no PIN rule), `attestation_bundle_version`, `attestation_bundle_sha256`, `firmware` and `touch` (as in the plan). `policy_read` is a boolean and the others are texts. | Proposed ([#18](https://github.com/truvity/ritueel/issues/18)), built as proposed |
| `aws-kms` | the ARN, the key's description and the digest of its policy | fixed with the key store ([#12](https://github.com/truvity/ritueel/issues/12)). `check history` requires only that the object is not empty. |

### The hash chain

Ceremony records form one chain (0006 rule 8). The first ceremony record of a bundle has no `prev_record_sha256`; every other names the one before it, so each ceremony folder names the one before it.

The checks of this part are built as library code (`internal/history`, with the readers in `internal/ceremony/files`), and the command `ritueel check history` is built on it. Its findings and exit codes are as written here.

`check history` walks the chain from the first ceremony record and reports each finding under one name:

| Finding | What it says |
|---|---|
| `chain-broken` | A ceremony record's `prev_record_sha256` is not the digest of a ceremony record. |
| `fork` | Two ceremony records name the same one. It is a critical finding (0006 rule 35). Its repair is not decided ([#138](https://github.com/truvity/ritueel/issues/138)). |
| `record-off-chain` | A `record.json` in a ceremony folder of `history/` is not on the chain. A record that cannot be read names no record before it, so it and every record after it are off the chain: each gets this finding, besides the own finding of the damaged record. |
| `record-not-canonical` | A ceremony record is not in canonical form. |
| `record-version-unknown` | The version of a ceremony record is not known: it is not `1` or `2`. Version 0.2.0 knows only `1`. |
| `record-invalid` | A ceremony record of a known version breaks the rules of this page: a member is missing, repeated or unknown, or has the wrong type; or an optional member is an empty text; or the member `ceremony` is not the name of the folder of the record; or a listed path has more than 12 elements; or `requests` does not fit the changes `bind-subkey` of `applied` ([the requests](/reference/ceremony-record/#the-requests)); or a member is in a record where the table does not allow it, among them: `declined` outside a declined outcome, `closes` in an `apply`, `plan_sha256`, `root` or `root_reason` in a closing record, `attempt_sha256`, `births_sha256`, `signatures_sha256`, `revocations` or `requests` outside a completed `apply`, or a `command` and an `outcome` that do not go together; or `record.json` is there and is not a regular file of at most 8 MiB. |
| `transcript-digest` | A transcript's digest is not the `transcript_sha256` of its ceremony record. |
| `file-digest` | A file that a ceremony record lists fails its digest, or is there and is not a regular file of at most 8 MiB: a folder, a link, a FIFO or a larger file. Nothing there is called absent (0006 rule 31). The files checked are the copies in `wanted/`, the artifacts, the plan and the attempt that a closing record names. The plan is checked against the `plan_sha256` of its record; for a closing record, the attempt of the ceremony it closes is checked against `closes.attempt_sha256`. The attempt and the journals of a ceremony with its own record are checked against `attempt_sha256`, `births_sha256` and `signatures_sha256` when the record has them ([the record](/reference/ceremony-record/#the-record)). The journals of a closed attempt are checked against the [members of `closes`](/reference/ceremony-record/#the-journals-of-a-closed-attempt). The two files of each request in [`requests`](/reference/ceremony-record/#the-requests) are checked against the newest record that names its `stem`, the one furthest along the chain. Today no ceremony replaces a request ([the bundle](/reference/bundle/): nothing under `requests/` is overwritten), so one record names a `stem`. An older record that names it is not compared, so that a later version can replace a request. A wanted file in `want/` may have changed since, because a person writes it. |
| `file-missing` | A file that a ceremony record lists is not there. It is an error, never "absent" (0006 rule 31). |
| `file-unlisted` | A file inside a trust set that no ceremony record lists, or a journal that a closing record says was [not there](/reference/ceremony-record/#the-journals-of-a-closed-attempt). A trust set is add-only history (record 0006, rule 31), and a consumer reads a file from the newest trust set that holds it, so a file added to a set would be read with no digest to cover it. The check walks every trust set that a record lists, to a bounded depth and a bounded number of entries. An entry that is not a file counts too: a link, a FIFO, a socket, or a folder that the walk does not enter because it is ten levels below the set. A folder that is entered and holds only listed files is not a finding. A name that starts with `.rt-`, in any case, inside a trust set, a file or a folder, is also this finding: a trust set is written whole under a temporary name and renamed into place (record 0006, rule 41), so a finished set holds no temporary name. The folder is not entered. Four names that a desktop system writes are this finding too, for a regular file as for any other entry: `.DS_Store`, `Thumbs.db`, `desktop.ini` and a name that starts with `._`. A consumer may read the whole folder, and such a file can hold anything, because nobody has checked its bytes, so a reader of a trust set must not read a file that no record lists. ritueel deletes nothing (record 0006, rule 45), so the person removes the file. |
| `trust-set-unlisted` | A trust set in `trust/` is not an artifact of a ceremony record, and no attempt of that ceremony is open, or an attempt is there and does not belong to this history (see `unfinished-ceremony`). A trust set whose name has no trust number (the digits before the first hyphen, from 1 up, with no leading zero and at most 15 digits), or whose number no open attempt of this history has as its `trust_sequence`, is also this finding. A trust set that a closing record lists is not this finding. It can show that the newest ceremony record was removed (0006 rule 34). |
| `unfinished-ceremony` | A notice. A trust set in `trust/` is not an artifact of a ceremony record, and an attempt of that ceremony is open. An attempt is open only when its plan belongs to this history: the `last_record_sha256` of the plan is the end of the chain, or the history has no ceremony record and the plan has none. A plan with no `last_record_sha256` in a history that has records does not belong to it, and the set is `trust-set-unlisted`. The line of the notice says that the end shown is the end before this ceremony. The command `close` finishes the ceremony. The notice shows that a plan, an attempt and a trust set fit one another, not that ritueel made them: anyone who can write the stick can write three small files. The files of such a set are covered by no digest until a record lists them, and the end line does not change. A set that no record lists is not trust material: `status` must not treat it as one. |
| `anchor-unknown` | The `last_record_sha256` of a root list in `trust/` is not the record before the ceremony that wrote the list: the `prev_record_sha256` of the record that lists its trust set, or, for an unfinished ceremony, the end that its plan names. For a trust set that a closing record lists, the ceremony that wrote the list is the closed one, so the anchor is the `last_record_sha256` of the plan of the ceremony that `closes.ceremony` names, and the list has none exactly when that plan names none; the plan is the one whose digest the attempt names, and the attempt is the one whose digest `closes.attempt_sha256` names. When that plan cannot be read, the anchor is not accepted. It is also this finding when the list has the member and its ceremony has no record before it (for a closing record: when the plan of the closed ceremony names no end), when the member is not a SHA-256 digest or not the digest of a record on the chain, when a root list cannot be read (a pin or an OpenPGP fingerprint that is not hexadecimal digits of the right length, 64 and 40, is such a case), when a root list has a `sequence` below 1, or no `sequence`, when a root list that is not the first has no `last_record_sha256`, and when two records that list one trust set have different records before them. In a trust set that nothing explains (it is `trust-set-unlisted`), a root list with no `last_record_sha256` is a second finding unless the set has the lowest trust number of all. The line of the finding says which case it is. |
| `root-returns` | A root list in `trust/` holds a root key whose pin, or whose OpenPGP fingerprint under another pin, an earlier root list of the bundle held and the root list before it did not (record 0006, rule 54). The check reads every trust set in `trust/`, also a set that no ceremony record lists, because `revoke` writes one. A pin or a fingerprint is read as the bytes of its hexadecimal digits: capital letters, white space at both ends, a `0x` prefix and the separators space, colon and hyphen make no other key. |
| `trust-sequence` | The trust sets that ceremony records list, taken in the order of the chain, have a folder number that is not the `sequence` of their root list, or a number that is not higher than the number before it. A listed set whose name has no trust number is also this finding. The sets of a fork and the sets that a closing record lists are left out. |
| `personal-set-invalid` | A trust set that a record lists has no root list, and it is not the trust set of a personal bundle as a ceremony writes it. A personal set is exactly two files, `<fingerprint>.pgp` and `<fingerprint>.asc`, with one fingerprint of 40 lower-case hexadecimal digits, and nothing else. This is what is built: a root with several keys needs a wider set ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 12), which the check refuses today. It is judged against the record that lists it and never against its own files: the `.pgp` file is the certificate whose digest the record lists, it is the certificate of the key in the names, the `.asc` file is byte for byte the armoured form of the certificate, the name of the folder is the trust number and the first eight characters of that digest, and the record names the fingerprint of the names as the OpenPGP fingerprint of its root. It is also this finding when no record lists the certificate, when the records that list it differ in its digest, its trust sequence or the fingerprint, when a file is a link, is not a plain file or is longer than a certificate may be, and when another trust set of the bundle has a root list: a personal set stands only in a personal bundle. A listed set with neither a root list nor the personal form is this finding too. So is a personal set that two records list at different places of the history ("the set is listed by records at different places of the history; a personal set is written by one ceremony"). For a set that a closing record lists, the trust number and the fingerprint are those of the plan of the ceremony that it closed, and a plan that cannot be read is this finding. The line of the finding names the set or the file and says which case it is. |
| `personal-set-continuity` | Two trust sets of a personal bundle, each whole, do not follow each other. The sets that the records of completed ceremonies list are taken in the order of the chain, and a ceremony only adds to a certificate: the next certificate is of the same key, and holds every packet of the one before it, byte for byte and in the same order. A certificate that lost a user ID, a subkey or a revocation, one that starts again from an older set, and one of another key are this finding, at the newer set. A set that a closing record lists takes no part, and neither does a set that is `personal-set-invalid`. |
| `unexpected-name` | A name that the rule for names does not allow (0006 rule 38), or an entry that ritueel does not write, in `history/`, in `trust/` or in a ceremony folder: a link, a FIFO, a socket or a device where a ceremony folder or a trust set belongs, and a link, a FIFO, a socket, a device or a folder where `attempt.json`, `births.jsonl` or `signatures.jsonl` belongs (when a record names the file by digest, the finding is its `file-digest` and this one is not said besides). A `plan.json` or a `transcript.txt` that is not a regular file is `file-digest`, because every record lists them; if no record could be read, it is the notice `unexpected-file`. The name is shown only with every character beyond printable ASCII written as an escape (0006 rule 46). A backslash is doubled, a byte that is not part of a valid UTF-8 sequence is written `\xNN`, and a space is written `\x20`, so that no two different names print as the same line and a name cannot carry words that read like another line. |
| `unexpected-file` | A notice. A name in `history/`, in `trust/` or in a ceremony folder that the rule for names allows and that no ceremony record lists, a plain file where a folder belongs, and a file in the folder `wanted/` of a ceremony that its record does not list. A name that a desktop system writes is, outside a trust set, a name like any other; inside a trust set it is `file-unlisted`. It is also a leftover temporary name, one that starts with `.rt-` in any case, in `history/`, in `trust/`, in a ceremony folder or in `wanted/`, which shows that a write stopped. The check skips such a name and does not read it (record 0006, rules 39 and 45); inside a trust set it is `file-unlisted`. The same rule for names holds inside a trust set that a record lists and inside `wanted/`: a name that it does not allow is `unexpected-name`. A `wanted` that is not a folder is `unexpected-file`. A ceremony whose record cannot be read is not walked for `wanted/`: its copies are not compared with a list that was not read. |

The check also walks `sealed/encryption/`, the backups of the encryption key. A make of the key writes one. An entry that no record lists is `sealed-unlisted`. A backup that an open attempt of a make may have written is the notice `unfinished-ceremony`. A completed make that does not list exactly one backup whose name fits its digest is `record-invalid`. So is a backup in any record but that of a make or of its closing, and a load record with an artifact or a root. The check does not yet hold the fingerprint in the name to the subkeys of the certificate.

Every finding ends the command with exit code 3, except `unfinished-ceremony` and `unexpected-file`: they are notices, the exit code stays 0, and their names are in `warnings` ([the output](/reference/cli/#machine-readable-output)). A history with no ceremony record has no finding and exits 0.

`unexpected-name` fails and `unexpected-file` does not, because ritueel never writes a name that the rule for names refuses (record 0006, rule 38), and never writes a link, a FIFO, a socket or a device into a bundle. Such an entry came from damage or from outside. A stray file with an ordinary name outside a trust set, for example one that a desktop system leaves, is common on a workstation, and a notice is enough for it. Inside a trust set a notice is not enough, because a consumer may read the whole folder.

A listed file that cannot be read is not a finding when the cause is something other than "does not exist", for example a refused permission: the command ends with exit code 1. Only "does not exist" is `file-missing`.

Exit code 1 means that the bundle was not checked: a file could not be read, a limit was met, or the folder is not a bundle. It is no check of the history, and it is never clean. A hostile stick can cause it, so a person who gets exit code 1 must not trust the stick.

`check history` reads files only. It does not read the [trace area](/reference/trace-area/). An attempt that exists only in the trace area is not seen, so the trust set of that ceremony is `trust-set-unlisted` and not `unfinished-ceremony`.

A trust set that a stopped ceremony left stays unlisted after `close` writes its closing record, unless the closing record lists it: the closing record names the attempt, and names the trust set only when it lists its files. For a stopped ceremony that adds subkeys to an adopted key, `close` lists the two files of the trust set that stands, with their digests, in the `artifacts` of its closing record. The set is then closed: it is not trust, no later ceremony builds on it, and its number is never used again. Before it lists the set, `close` holds it to the plan and the journal, and a set that a run of that plan could not have written is refused (`set-stands`), with nothing written. A stopped adoption whose root file or trust set stands is refused with the same reason. When a closing record lists the set, `check history` reads it like any other set that a record lists: it looks in it for files that no record lists, and the anchor of its root list is the end that the plan of the closed ceremony names (see `anchor-unknown`). A trust set that a closed, stopped ceremony left and that no closing record lists is `trust-set-unlisted`.

A stopped birth of main keys is closed in the same way. Its run writes the files one by one, so `close` lists each finished file that stands under `roots/` and in the trust set, which may be a part of a set. A file that the plan could not have written is refused (`set-stands`). `check history` holds each listed file to its digest and does not judge the set as a set of a key. A temporary name in such a set is a notice. A folder of that trust number with no finished file is a notice too, because no record can list it. The closing record holds no list of keys: the transcript of the close says which keys exist or may exist.

A completed birth of a company's root is held to what it names. Each of these is `record-invalid` on its record, or on the closing record of a birth:

- the closing record says it closes a company's birth, and the attempt or the plan it names is not one;
- the record lists the `root.json` of a company's key, and `applied` does not say `make-company-key`;
- the plan is not that of the birth of these two labels, or `trust_sequence` is not that of the plan;
- a `root.json` cannot be read, is not of a company's key of its label, or names another card or row than the plan;
- the two `root.json` files name one card, or one key is named by two labels;
- a revocation or removal authorisation is missing, or differs from the one that its `root.json` names;
- the signatures are not those of a birth;
- the sealed files are not one for each of the two cards;
- the journal of births cannot be read, names a key twice, or does not hold exactly the lines of the plan, deletes included;
- the recovery files, `recovery-pair.json` and the attestation of a recovery key do not name the key of the journal;
- the root list does not hold the sequence of the plan, or the pins and fingerprints of the two keys and no other.

Revocation material in the bundle is `file-unlisted`. In the trust set of a closed birth, a file that a birth does not write is `record-invalid`. So is a set of another number than the closed plan names.

The next birth after a stopped one deletes first. Its plan has a step `delete-half-born-key` on each card, and `half_born` names the stopped ceremony, the label and the public key digest when it was read. The person confirms all deletes before the first one, with the word `delete`. A key that the stopped birth did not read cannot be told from a finished key of another bundle, or of a newer copy of this one. For each such key, in the order shown, the person adds one space and the first 8 characters of its public key SHA-256. A key that a completed ceremony names is never deleted. Each delete gets a line of `births.jsonl` with the purpose `half-born-deleted`. Its `label` is the new key of that slot, and its digest is that of the deleted key. A completed birth settles only the slots of its keys. A key in another slot, or on another card, is still listed for a later birth.

A card can be lost or broken. When the root file no longer names the card of such a key, the birth goes on without a delete there. The plan lists the key in `left_behind`: `ceremony`, `label`, `card`, `serial`, `slot`, and `public_key_sha256` when the key was read. The plan and the end of the run say that the key was not deleted and stays on that card. It is not a key of the bundle, and nothing of it is published. When the card turns up, do not reset it, because it may hold other root keys ([record 0003](../decisions/0003-root-cards.md), rule 17). Delete only that slot, and only when you know that no birth ended well there. When the root file names the card but asks for no key in that slot, the plan is refused.

If only the newest `record.json` is removed, its ceremony folder still holds a plan, an attempt and a trust set. On disk that is the same as a ceremony that stopped before its record was written (0006 rule 34), so the result is the notice `unfinished-ceremony` and exit code 0. The end line then shows the end before that ceremony, and a lower count. A person who compares the end line with the end that they wrote down after the last ceremony (0006 rule 11) sees the difference. Removing the whole newest ceremony folder with its trust set leaves a shorter history that is whole, and the same comparison finds it. `status` is the command for which an unfinished ceremony is critical (exit code 12).

A run is bounded, so that a damaged or hostile stick cannot make it long. A run reads at most 1 GiB in all, digests at most 131,072 different listed files, and looks at at most 131,072 names in all: the names of `history/`, of `trust/`, of each ceremony folder, and of the walk of the trust sets and the `wanted/` folders. The places that the records give to trust sets are at most 131,072 in all: a set that more than one record lists stands at one place for each different record before a record that lists it, and the finding `root-returns` judges it at each; a bundle that follows the rules has one place for each set. A set that no record lists is not counted here. A listed path has at most 12 elements. A file is read only if it is a regular file of at most 8 MiB, and a folder is listed only if it holds at most 65,536 names ([the bundle](/reference/bundle/#the-root-folder-of-the-writer)). The walk of a trust set and of a `wanted/` folder is bounded in depth and in the number of entries. A run that meets a limit ends with exit code 1 and is never clean. At most 1,000 findings of one code are shown, and the command prints how many it left out, for example "N more findings not shown".

The ceremony records are not signed by a root. The digest of the end of the history goes into the next signed root list ([the root list](/reference/root-list/#the-list)), which anchors the chain up to that ceremony without another use of the root (0006 rule 8). After every ceremony and every join, ritueel prints the first eight characters of that digest and the count of ceremony records (0006 rule 11; [the end of the history](/reference/bundle/#the-end-of-the-history)).

## The transcript

`history/<ceremony>/transcript.txt` is UTF-8 text with LF line endings: every line ritueel printed during the ceremony, on either stream, in order, without terminal control sequences. ritueel writes it itself; it is never a capture of the terminal, so it holds nothing the holder typed (0006 rule 9). It ends with the last line printed before the ceremony record is written; its SHA-256 is in the ceremony record.

## What other records put in a ceremony record

A record that decides a field of the ceremony record is named here. A list of fields that a record leaves to a reference page lands in this table, with the rule that decides it.

| Record and rule | What the ceremony record carries | Member |
|---|---|---|
| 0002 rules 7 and 8; 0005 rule 27; 0008 rule 6 | That a key file can be copied. | `root.copyable` |
| 0003 rule 4 | The version of the slot map. | `slot_map_version` |
| 0003 rule 9 | The serial of a card, never the name of another bundle. | `evidence`, fixed with the key stores |
| 0004 rule 8 | The key ARN and the digest of the key policy of a cloud key. The role session of the ceremony role is also in the ceremony record. | `cloud_root`, for a company's root in AWS KMS |
| 0005 rule 3 | Where the ceremony ran. | `ran_on` |
| 0005 rule 20 | That the accepted limit was shown. | `limit_shown` |
| 0005 rule 26 | That a root is a test root (TEST ONLY). | `root.test` |
| 0007 rule 20 | That the holder reviewed the advisories. | `advisory_review` |
| 0007 rule 23 | The digest and the reason of each revocation signature, never the signature. | `revocations` |
| 0002 rule 13 | A warning that the OS keyring backend can be insecure and has no copy. | Not fixed; with the keyring store ([#60](https://github.com/truvity/ritueel/issues/60)) |

## Versions and compatibility

- The plan, the attempt and the ceremony record each carry `version`. This page is version `1` of the attempt, and versions `1` and `2` of the plan and the ceremony record. The journals and the copies of the wanted files carry none.
- ritueel writes the lowest version that can hold a file, and refuses a higher one ([record 0033](../decisions/0033-a-signed-intermediate-in-version-2-of-the-plan-and-the-record.md), rule 5).
- **Version 2 of the ceremony record** is for:
  - a yes in the window (0018 rule 8);
  - the revocation of [a company's root key](#the-revocation-of-a-companys-root-key);
  - the birth of a [certificate root](#a-certificate-root);
  - the birth and the renewal of a [root in AWS KMS](#the-plan-of-the-birth-of-a-cloud-root);
  - an [added root key](#an-added-root-key);
  - the [end of a root key](#the-end-of-a-root-key);
  - a renewal of a company's root that goes on [without a request](#the-renewal-of-a-companys-root);
  - a ceremony that signs [an intermediate](#an-intermediate);
  - the birth of the first two main keys of a person [with no earlier key](/reference/personal-openpgp/#with-no-earlier-key);
  - the birth of the main keys of [a key for software](/reference/bundle/#a-key-for-software), with `for_software`;
  - the birth of [a new pair of main keys](/reference/personal-openpgp/#a-new-pair-of-main-keys) that replaces a person's published key: two births with `overlap_until`, in a history that adopted no key or ended it;
  - [adding day-to-day keys](#adding-and-ending-day-to-day-keys), with the change `add-subkey`;
  - binding [a signing key in AWS KMS](#the-plan-of-a-signing-key-in-aws-kms), with `cloud_signing_key`.
- **Version 2 of the plan** is for:
  - the birth and the renewal of a [certificate root](#a-certificate-root);
  - an [added root key](#an-added-root-key);
  - the [end of a root key](#the-end-of-a-root-key);
  - a ceremony that signs [an intermediate](#an-intermediate);
  - the birth and the renewal of a [root in AWS KMS](#the-plan-of-the-birth-of-a-cloud-root);
  - a renewal of a company's root that goes on [without a request](#the-renewal-of-a-companys-root);
  - a birth of main keys [with no earlier key](/reference/personal-openpgp/#with-no-earlier-key): the first two, and each later standby of that person;
  - the birth of [a new pair of main keys](/reference/personal-openpgp/#a-new-pair-of-main-keys): `main_key_birth` has two `keys`, a `certifier` and `overlap_until`;
  - the revocation of [the subkeys of a lost card](#the-revocation-of-the-subkeys-of-a-lost-card) by the key that a new pair replaces: `card_revocation` has a `root_card`, and `fingerprint` is not `published`;
  - a plan that holds `for_software` in `main_key_birth`;
  - [adding and ending day-to-day keys](#adding-and-ending-day-to-day-keys): a plan with `subkey_changes`;
  - making and binding [a signing key in AWS KMS](#the-plan-of-a-signing-key-in-aws-kms): a plan with `cloud_signing_key`.
- A plan of version 2 is read in its canonical form only.
- Any other ceremony that is confirmed on the command line still writes version `1`, so its files stay readable for 0.1.0 and 0.2.0. One history can hold both. Versions 0.1.0 and 0.2.0 refuse a plan of version 2, and a history that holds a version 2 record with `record-version-unknown`, and change nothing. No release writes version 2 yet.
- From the first version, 0.1.0, on, these formats are [fixed](https://github.com/opwerm/ritueel/blob/main/GOVERNANCE.md#formats-fixed-by-the-first-version): what a released version wrote stays readable.
- A change to a member or a rule of any of the three is a new version of that file. Adding a member is a change too, because a reader refuses an unknown member.
- **Ceremony records are never rewritten**, because a rewritten ceremony record breaks the chain. So a release of ritueel reads every ceremony record version that any earlier release wrote, and a reader that meets a version it does not know refuses it and names it, rather than skipping it.
- A plan or an attempt is read only by the release that wrote it, or a later one; a release refuses a plan of a version it does not write.

## Later

These are later. They are not rules, and this page does not write them.

- A store of every old text of a wanted file. Until then the copies in each ceremony folder and git keep the old texts.
- Change sets over several files.
- A decided repair of a fork ([#138](https://github.com/truvity/ritueel/issues/138)).
- The sealed single-file export of a bundle, for backups.
- Trust numbers that skip.
- The state of a root key as files. Until then it is read from the ceremony records and the newest root list.

## Follow-ups

- The code that writes and checks these files, with the tests of issue #9's done-when ([issue #9](https://github.com/truvity/ritueel/issues/9)): the plan, the lines of the two journals. `check history` is built; the writers of the files are not. The steps of a write are built in the package `internal/fsx` ([the bundle page](/reference/bundle/#how-a-file-is-written)).
- The `evidence` members of the `aws-kms` store ([issue #12](https://github.com/truvity/ritueel/issues/12)), and the final names of the members of `piv` and `openpgp-card` ([issue #11](https://github.com/truvity/ritueel/issues/11), [issue #18](https://github.com/truvity/ritueel/issues/18)).

## Standards

| Standard | Used for |
|---|---|
| [RFC 8785](https://datatracker.ietf.org/doc/html/rfc8785) | The canonical form of the plan, the attempt and the ceremony record. |
| [RFC 5280](https://datatracker.ietf.org/doc/html/rfc5280) | `TBSCertificate`. |
| [RFC 9580](https://datatracker.ietf.org/doc/html/rfc9580) | The data an OpenPGP signature hashes. |
| [RFC 7515](https://datatracker.ietf.org/doc/html/rfc7515) | The JWS signing input of the root list. |
| [RFC 3339](https://datatracker.ietf.org/doc/html/rfc3339) | Times. |
