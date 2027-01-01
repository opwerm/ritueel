---
title: The bundle, the wanted files, root profiles and key files
description: The layout of a ritueel bundle, who writes each part, how a file is written, what join does, and the wanted files and root profiles.
sidebar:
  order: 6
---

*Partly built. `ritueel new` writes the starter wanted files; `apply` writes the plan and ceremony folders, `roots/` and the trust sets; `close` writes the closing records and `check restore` the restore reports; `check history` and `status` read the bundle. For keys on root cards and in AWS KMS `apply` also writes the `attestation/` files, and for cards the request and answer for card secrets. A root in AWS KMS was tried with a made-up service only. Not built: `join`, `want`, the answers to requests for subkeys, and the writers of the card maps and the `aws_kms` block. Of the sealed files, `apply` writes [the sealed Admin PIN of a card](/reference/cards/#setting-up-the-admin-pin) and [the backup of an encryption key](#the-backup-of-an-encryption-key). This is the layout the M2 code writes ([issue #8](https://github.com/truvity/ritueel/issues/8), [issue #9](https://github.com/truvity/ritueel/issues/9)); the rules it follows are in [record 0006](../decisions/0006-bundle-history-and-trust-files.md) and [record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md). From the first version, 0.1.0, on, the formats that it writes are [fixed](https://github.com/opwerm/ritueel/blob/main/GOVERNANCE.md#formats-fixed-by-the-first-version).*

ritueel keeps everything it knows about one organisation or one person in one **bundle**, a directory of plain files with a fixed structure ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 1). A person writes only the **wanted files**. ritueel writes the rest, and it only adds files: it never rewrites a file of the history (record 0006, rule 31). [Learn](/learn/the-history/) advises on where to keep the bundle and how to back it up and restore it. ritueel needs no git (record 0006, rule 7), and the holder is still advised to keep the bundle in version control (record 0006, rule 11).

The bundle holds the wanted files, the history, the trust sets, the certificates, public keys and attestations of the root keys, the digests of the revocation signatures, the card files and card maps, the sealed secrets of cards ([record 0003](../decisions/0003-root-cards.md), rule 15) and, in a personal bundle, the wrapped backup of the person's encryption subkey ([record 0008](../decisions/0008-a-persons-own-key.md), rule 10). It never holds a private key in clear, a PIN the holder types, a passphrase or a revocation signature (record 0006, rule 1). Losing it loses the card files, the attestations and the OpenPGP creation times, so it is part of every key's identity (record 0006, rules 10 and 11). The private key of a software root key lives in a **key file outside it** ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md), rule 30).

## One bundle for one organisation or one person

A bundle has its own history, trust sequence and one root of each kind it uses (X.509, OpenPGP, SSH CA). A company bundle also has a root list; a personal bundle has none ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 2). The keys of a root are labelled `A` and `B`, then the next letter. A holder with a personal key and a company keeps two bundles, for example `personal/` and `acme/`. Across bundles a root key is written with the bundle's name, `acme/A` (record 0006, rule 3). Two bundles may share a pair of root cards. Each keeps its own card files, its own sealed copy of the card secrets and its own rows ([the cards page](/reference/cards/), [record 0003](../decisions/0003-root-cards.md), rules 8 and 9).

A **card** is a hardware token, such as a YubiKey. A **card file** is the wanted file of one card. A **row** is the four PIV slots that a card keeps for the keys of one bundle ([record 0003](../decisions/0003-root-cards.md), rules 3 and 5).

A bundle is named by its directory (record 0006, rule 3). `ritueel new` refuses a folder that is below a folder that holds a name `ritueel.yaml`, of any kind.

:::note[Proposed]
What `acme/A` names when one letter labels the keys of several roots in one bundle is open ([issue #137](https://github.com/truvity/ritueel/issues/137)).

No file stores the bundle's name. `name` in `ritueel.yaml` is the name in the root keys' subjects, `CN=Example Root A`, and is not the bundle's name: the bundle `acme` may have `name: Acme Corp`. Two bundles may then issue the same subject, and whether `name` must differ between bundles is open ([issue #8](https://github.com/truvity/ritueel/issues/8)). Each bundle has its own unlock key and recovery key, which open its key files as [record 0002](../decisions/0002-where-a-key-lives.md), rule 27, says. With the passkey way, a card shared by two bundles holds one credential for each. How the slot 9d fallback works for two bundles is open, because the card has one 9d key ([issue #11](https://github.com/truvity/ritueel/issues/11)).
:::

## The layout

Every folder and file has one of five marks.

| Mark | Meaning | Who writes it |
|---|---|---|
| **WANTED** | A person says how it should be. | A person, on the workstation only ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 5). `new` writes the starter files once ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md), rule 20). |
| **SEEN** | What a check read from the world. | A read-only check. The next check of a card replaces its map whole ([record 0003](../decisions/0003-root-cards.md), rules 5 and 6); a restore check adds a report and never replaces one. |
| **HISTORY** | What happened. | A ceremony, and only by adding files. Nothing is overwritten ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 31). |
| **REQUEST** | A request in, an answer out. | The requester writes the request; a ceremony adds the answer beside it (record 0006, rule 6). |
| **BUILT** | Found each time from the wanted files, the history, the date and the requests. | Nothing is stored. What is not applied yet is of this kind ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md), rule 4). |

The tree of a bundle `acme`, with root keys on cards and in a cloud key service:

```text
acme/
├── ritueel.yaml                       WANTED   settings
├── want/                              WANTED   one strict YAML file for each object
│   ├── cards/                         one for each card: root-a.yaml, root-b.yaml, day-ana.yaml, …
│   ├── roots/                         one for each root: acme-tls.yaml, acme-release.yaml, acme-ssh.yaml
│   ├── delegations/                   one for each delegation: acme-ca.yaml, acme-release.yaml, …
│   └── openpgp.yaml                   the further user IDs of a person's key (personal bundle)
├── seen/                              SEEN     one card map for each card
├── sealed/                            HISTORY  the sealed card secrets
├── roots/A/                           HISTORY  root.json and attestation/, written once
├── requests/acme-ca-2027/             REQUEST  the request, and once given the answer
├── history/20261120T100000Z-apply/   HISTORY  one ceremony folder for each ceremony
│   ├── plan.json                      the plan
│   ├── wanted/                        exact copies of the wanted files the plan used
│   ├── attempt.json                   written before the first key is born
│   ├── births.jsonl                   the birth journal
│   ├── signatures.jsonl               the journal of signatures
│   ├── transcript.txt                 what ritueel printed
│   └── record.json                    the ceremony record, written last
├── trust/13-b41e07a9/                 HISTORY  one trust set; its name carries its number and its identity
└── drills/                            SEEN     the reports of the restore check, which the holder commits; each run adds one
```

The names `ritueel.yaml`, the eight folders `want/`, `seen/`, `sealed/`, `roots/`, `requests/`, `history/`, `trust/` and `drills/`, and the six files of a ceremony folder are decided, in lower case with no spaces ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rules 5 and 37).

The names of the folders inside `want/`, of `wanted/` in a ceremony folder, of the files under `roots/<label>/` and `sealed/`, and the spelling of the names that carry an identity are those on this page. The names under `seen/` are not built and not fixed.

| Path | Mark | Written by | Holds |
|---|---|---|---|
| `ritueel.yaml` | WANTED | A person | The settings: name, release address, policy, the KMS account, keyring and keyservers ([below](/reference/bundle/#ritueelyaml)). |
| `want/…` | WANTED | A person; `want` writes only what the person saves | One file for each card, root and delegation, and the user IDs ([the wanted files](/reference/bundle/#the-wanted-files)). |
| `seen/…` | SEEN | The read-only card check | The map of one card: every slot of its PIV, OpenPGP and FIDO2 applications and its use ([cards](/reference/cards/)). |
| `sealed/…` | HISTORY | Adoption or [set-up](/reference/cards/#setting-up-the-admin-pin) of a card, or a [second bundle's copy](/reference/cards/#a-pair-shared-by-bundles), on the workstation only; it never runs on the stick ([record 0003](../decisions/0003-root-cards.md), rule 15; [record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md), rule 19) | This bundle's own copy of a card's management key, PUK and, on a day-to-day or rehearsal card, Admin PIN. Each is sealed under a passphrase of its own; a root card's file is not built. The record names the current file ([the sealed file](/reference/cards/#the-sealed-file)). |
| `roots/<label>/root.json` | HISTORY | The ceremony that makes the key, once | The facts of one root key ([below](/reference/bundle/#rootjson)). |
| `roots/<label>/recovery-software-pair.json` | HISTORY | The birth of a company's root with recovery keys, once. Built | The public halves of the [recovery pair in software](/reference/recovery-software/). It stands under the first label of the birth only. |
| `roots/<label>/attestation/` | HISTORY | The same ceremony | For a root key on a card or in KMS: the attestation, or the key's description and policy, as read at the first `apply` ([cards](/reference/cards/#files), [KMS](/reference/kms-root/#evidence-files)). |
| `roots/<label>/ssh-break-glass.pub` | HISTORY | The same ceremony, from M4 with the cloud store | The break-glass SSH CA key of the root key, one OpenSSH line ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 29; [the SSH CA key list](/reference/ssh-ca-key-list/#how-a-key-enters-the-list)). |
| `requests/<name>/` | REQUEST | The requester writes the request; a ceremony adds the answer (requests in, answers out: [record 0001](../decisions/0001-what-ritueel-is.md), rules 3 to 7) | One folder for each request; `<name>` is the stem of the [hand-off contract](/reference/hand-off-contract/#messages-and-files). It holds the request files and, once given, the answer beside them: `<name>.result.json`, and `<name>.cert.pem` or `<name>.bound.pgp` ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 6). A [renewal](/reference/ceremony-record/#a-renewal), not built yet, needs no new request and writes no answer for a key that `ritueel` made; the request of an outside requester for a renewal has a folder and a stem of its own, as for the [renewal of an intermediate](/reference/ceremony-record/#renewing-an-intermediate), which is built. A folder of a [request for card secrets](/reference/cards/#a-pair-shared-by-bundles) holds no file of a delegation request, and no delegation has its name. It holds `<name>.card-secrets.json` (the request, mode 0644) and, once answered, `<name>.card-secrets.age` (the answer, mode 0600; delete it after use, and do not commit it). |
| `history/<ceremony>/` | HISTORY | A ceremony; `close` writes a closing record | One ceremony folder for each ceremony, with the [ceremony files](/reference/ceremony-record/): the plan, exact copies of the wanted files the plan used, the attempt, the [birth journal](/reference/ceremony-record/#the-birth-journal), the journal of signatures, the transcript and the ceremony record ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 7). Each ceremony record names the one before it (record 0006, rule 8). |
| `trust/<number>-<identity>/` | HISTORY | A ceremony, built beside and renamed into place; also `revoke`, which writes the trust set without the key ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 11) | One trust set ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 12): `root-list.json`, `root-list.jws` and `ca-bundle.pem` ([the root list](/reference/root-list/#files)); from M4 `crl-<label>.pem` for each active root key that has signed one ([the CRLs](/reference/crl/#files)); from M4 `ssh-ca-keys.json`, `ssh-ca-keys.jws` and `ssh-user-ca-keys.pub` ([the SSH CA key list](/reference/ssh-ca-key-list/#files)); from M2, when the root list pins OpenPGP primaries, `keyring.gpg` ([the first form of the keyring file](/reference/keyring-package/#the-first-form-of-the-keyring-file)); from M5 the same file also holds the subkeys and their bindings ([the keyring package](/reference/keyring-package/#files)). The package `internal/trustset` builds the three files of the list, and its function `SetName` spells the name. The trust set of a personal bundle has no root list: it is exactly two files, `<fingerprint>.pgp`, the person's public certificate, and `<fingerprint>.asc`, its ASCII-armoured form, in a folder `trust/<number>-<8 characters>/`, where the number is the trust number (1 for the adoption, and the next free number for each change of user IDs) and the eight characters are the first of the SHA-256 of the `.pgp` file. `check history` judges it as a whole ([the hash chain](/reference/ceremony-record/#the-hash-chain)). |
| `drills/` | SEEN | The restore check; the holder commits the reports | Reports of the restore check: `check restore` adds one, `<time>-restore.json`, for each run that reaches a verdict, and never replaces one. They are not ceremony records and stay out of the hash chain ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 26). |

An inert proposal of the page ([record 0010](../decisions/0010-the-engine-the-process-and-the-page.md), rule 12) is not a wanted file and has no mark here. It is built after the first build of the page. Where it waits and what it may hold are open ([issue #147](https://github.com/truvity/ritueel/issues/147)).

A personal bundle also holds the wrapped backup of the encryption subkey (record 0008, rule 10): [the backup of an encryption key](#the-backup-of-an-encryption-key).

- A ceremony only adds files. Nothing under `history/`, `trust/`, `sealed/` or `requests/` is ever overwritten ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 31). `seen/` is the one place that is replaced: a check writes a new map whole over the old one.
- The bundle keeps no second copy of a root key's certificate or public key. They are in the newest trust set that holds them (record 0006, rule 12), because a copy that a ceremony replaced would break rule 31 of record 0006. `check request` reads the roots from that set. It refuses when the newest set is of a birth of a company's root that was closed, or that has an attempt and no record. It reads no older set. It does not check the signature file or the expiry of the set, and it says so with the warning `trust-set-unchecked`.
- ritueel never changes a wanted file on its own, and never changes a request. It adds the answer beside it (record 0006, rules 5 and 6). A person edits no other path than the wanted files and the requests.
- ritueel refuses a request whose folder already has an answer (record 0006, rule 6).
- The bundle is found by `--dir DIR`, or is the current directory when it holds `ritueel.yaml` ([Commands](/reference/cli/#flags-every-ceremony-shares)).
- Outside the bundle are the key files of a software root key ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md), rule 30) and the revocation material (record 0007, rule 23).

### Where the trust sequence is carried

The trust sequence is one integer for the bundle. It grows by one whenever any trust file changes, there is no second counter, and every trust file carries it ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 14). A stopped and closed ceremony keeps the number of its trust set, and it is not used again. So the numbers of the root lists can skip there, and the next list is built with that number counted as taken. It grows for the holder: a host that takes a root list by the way back holds a lower number afterwards, or the same number with another list ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 53). It is carried here:

| Trust file | Where it carries the sequence |
|---|---|
| The root list | The member `sequence` ([the root list](/reference/root-list/#the-list)). |
| The SSH CA key list | The member `sequence` ([the list](/reference/ssh-ca-key-list/#the-list)). |
| The CA bundle | The first line, `# trust-sequence: <sequence>` ([the CA bundle](/reference/root-list/#the-ca-bundle)). |
| A CRL | The CRL number ([the profile](/reference/crl/#the-profile)). |
| The keyring package | The version, `<year>.<sequence>` ([the package](/reference/keyring-package/#name-and-version)). |
| The trust set of a personal bundle | The number at the start of its folder name. |

## The backup of an encryption key

`apply` writes it when it [makes the key](/reference/personal-openpgp/#the-encryption-key). The path is `sealed/encryption/<fingerprint>-<8 characters>.age`: the fingerprint of the subkey and the first characters of the SHA-256 of the file. No file is ever replaced or removed, so the backups of older keys stay.

The file is binary age with one scrypt stanza of work factor 18, at most 16 KiB. It opens with **a passphrase of its own**: choose one that opens no other file. You type it twice, and the run opens the file with it before anything public is written. No recovery key is printed on paper: whoever loses the passphrase loses this way into the backup.

The content is one JSON object, read strictly:

| Member | Value |
|---|---|
| `version` | `1` |
| `type` | `openpgp-encryption-key` |
| `primary`, `fingerprint` | The fingerprints of the primary and of the subkey. |
| `algorithm`, `kdf` | `cv25519`, `sha256-aes128`. |
| `created` | The creation time of the subkey. |
| `generation` | The `encryption_generation` that the key was made for. |
| `ceremony` | The ceremony that wrote the file. |
| `secret_key` | Base64 of the 32 bytes of the private key, clamped, in the form of RFC 7748. |
| `openpgp` | An armoured secret key block that GnuPG imports: the primary with no secret, its user ID, the encryption subkey and its binding. The subkey has no passphrase inside the block. |

[The guide](/guides/personal-openpgp/#open-a-backup-by-hand) says how to open it with `age` and GnuPG.

## How a file is written

[Record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 31, decides: a ceremony only adds files, each named by its identity (a digest or a time) and written whole or not at all. These are the steps: under a temporary name, then one rename. The commands write in this order, so a stop leaves a file whole or leaves it unwritten. The package `internal/fsx` does these steps; `new`, `apply`, `close` and `check restore` use it. [The root folder of the writer](/reference/bundle/#the-root-folder-of-the-writer) and [Names](/reference/bundle/#names) say what else it promises.

| # | Step | Source |
|---|---|---|
| 1 | Write the whole content under a new name in the same folder (a temporary name: 15 characters, a fixed prefix and a random part, never the final name). The name is `.rt-` and 11 random lower-case letters and digits. | [0006](../decisions/0006-bundle-history-and-trust-files.md) rules 31, 32 and 39 |
| 2 | Flush the file, so that the data reaches the disk. | 0006 rule 40 |
| 3 | Rename it to its final name. A name in `history/`, `trust/`, `sealed/` or `requests/` is never replaced, so the rename refuses to replace. When the final name exists, the write fails and the file at that name is unchanged. Every name carries its identity, so two writers do not meet on one name. | 0006 rules 31 and 40 |
| 4 | Flush the folder. | 0006 rule 40 |
| 5 | A set of files, such as a trust set, is built in a folder beside its final name, under one temporary name (step 1). The folder is opened and must be empty, or the write stops. The files in it have their own names. Each file is flushed, then the folder is flushed, then the folder is renamed into place by a rename that refuses to replace, and its parent folder is flushed. Its final name carries its number and its identity. | 0006 rules 12, 31, 32 and 41 |
| 6 | The ceremony record is written last, after the transcript and the artifacts. It lists them by digest and ends the ceremony. A ceremony folder with no ceremony record has not ended. If it holds an attempt, `status` shows it as critical until a person closes it. | [0005](../decisions/0005-a-ceremony-and-where-it-runs.md) rules 10 and 12; 0006 rule 8 |
| 7 | The attempt is written before the first key is born. Each key goes into the birth journal as soon as it exists, and each signature into the journal of signatures. The attempt is written like every other file, so its name is taken once. A journal is the one kind of file that stands at its final name while it grows. It is made empty by a create that fails if the name exists. A line and its line break go in one write, then the file is flushed. A line that holds a line break is refused. A half last line counts as not written, and the reader returns it apart. The journals are files of the finished bundle. On the stick, while the ceremony runs, the attempt and the journals are trace records in the [trace area](/reference/trace-area/), and the files are made from it when the ceremony ends. | 0005 rules 10, 36 and 39; 0006 rule 43 |
| 8 | A file that a ceremony record lists and that fails its digest is an error for every reader. It is never "absent". | 0006 rule 31 |

- When a write or a flush returns an error, ritueel stops at once with an error. It does not retry, and it does not print the line that says the write was flushed ([0006](../decisions/0006-bundle-history-and-trust-files.md) rule 33). The first error stops the writer for good: every later call of it and of its journals returns that error and reaches nothing on the disk. An error because the name exists is such an error ([0006](../decisions/0006-bundle-history-and-trust-files.md) rule 44).
- An empty folder, such as a ceremony folder, is made at its final name by one call, and its parent folder is flushed. It needs no temporary name: it is whole when it is empty. It fails when anything has that name ([0006](../decisions/0006-bundle-history-and-trust-files.md) rule 42).
- The mode of a file must give its owner the read bit, and the mode of a folder the read, write and search bits. Another mode is refused ([0006](../decisions/0006-bundle-history-and-trust-files.md) rules 40 and 42).
- A name that ritueel refuses before it touches the file system ([Names](/reference/bundle/#names)) is not an error of the file system, and it does not stop the writer.
- A cut leaves what the step it fell in leaves. A cut before the rename (step 3) leaves the file under its temporary name and nothing at its final name. A cut after the rename leaves the whole file at its final name, as far as the data reached the disk before the rename. A cut while a set is built leaves a folder with a temporary name, and no trust set at the final name. Nothing is deleted, so these names stay ([0006](../decisions/0006-bundle-history-and-trust-files.md) rule 45).
- A leftover temporary name is never read as a record. A reader of a bundle skips every name that starts with `.rt-`, in any case, because a temporary folder holds whole files under ordinary names. `fsx.ReadDir` lists every name and leaves the skipping to its caller. A path that is only read may name a leftover, to look at it ([0006](../decisions/0006-bundle-history-and-trust-files.md) rule 45).

:::note[Proposed]
These parts of the steps are not decided and are fixed with the code ([issue #8](https://github.com/truvity/ritueel/issues/8)).

- A file that was never renamed to its final name is not a file of the bundle, and a new write may take that name. What ritueel does with a file at its final name that fails its digest is open ([issue #181](https://github.com/truvity/ritueel/issues/181)).
- After a stop, `close` lists a file or a folder with a temporary name with its digests. When the ceremony record is written and the rename has not happened, the next command finishes the rename first.
- After a write to the stick, ritueel prints "flushed; the join on the workstation checks every file", and not "safe to remove". A removable stick can report a flush it did not do.
:::

Not yet proven on a real stick: a cut during a write can break a bundle there. A folder's list of names was lost, and one sector kept the content of the write before it ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md), [issue #181](https://github.com/truvity/ritueel/issues/181)). The order of the steps does not prevent that. A flush that returns without an error is only the report of the stick.

The rename that refuses to replace is a call of the system: `renameat2` with the no-replace flag on Linux, and `renameatx_np` with the exclusive flag on macOS. On a file system or a system that cannot refuse a rename over an existing file, ritueel stops with an error: it never replaces a file and has no second way to write one. Its manual page lists ext4, btrfs, xfs and vfat and does not list exFAT (read 2026-11-12). In a trial on 2026-11-12 in a virtual machine, the rename worked on exFAT with the kernel of the offline system. It is not tested on a real stick. The file system of the stick is exFAT ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md), rule 31).

### The root folder of the writer

The writer works from the bundle's root folder. `fsx.Open(root)` opens that folder once, and every path the writer is given is relative to it, with `/` as the separator. The writer walks each path from the root, one element at a time. It follows no symbolic link, in any element of a path and at the final name, for a write and for a read: a link, or an element that is not a folder, is an error that names the element. It replaces nothing: a file is made by an exclusive create, and the rename refuses an existing name. A read opens a file without following a link and without waiting, so a FIFO is not waited on, and it reads only a regular file of at most 8 MiB. Anything else is an error, and never a cut-off read. The writer cannot tell whether the root is the right folder, and it does not look at what the root is mounted on. All of this holds as long as no other process that can write into the root moves a folder that the writer has open. A `Writer` that is copied by value after its first use refuses every call (`ErrCopied`).

A read is bounded, so that a damaged or hostile stick cannot fill the memory. A file is read only if it is a regular file of at most 8 MiB (`MaxReadSize`). A folder is listed only if it holds at most 65,536 names (`MaxDirEntries`). A journal is read only if it has at most 65,536 lines (`MaxJournalLines`). Beyond a limit the read is an error that wraps `ErrTooMany`, and nothing is returned in part. A ceremony has a few dozen journal lines, so a limit is about a thousand times what a bundle needs. A name in a list is data from the stick, not a name that ritueel made. A reader checks it with `fsx.CheckName` ([0006](../decisions/0006-bundle-history-and-trust-files.md) rule 46) before it shows the name or uses it in a path, and shows it only as escapes, with a backslash doubled, so that two different names never print as the same line.

### How a name carries its identity

| What | Its name | Source |
|---|---|---|
| A ceremony folder | The time in UTC and the command, for example `20261120T100000Z-apply`. | 0006 rule 31. |
| A trust set | Its number and the first eight characters of the SHA-256 of its `root-list.json`, for example `13-b41e07a9`. | 0006 rules 12 and 31. |
| An answer to a request | The stem of the request, in the folder of the request. | 0006 rule 6 |
| A copy of a wanted file | Its path under `wanted/` in the ceremony folder. | 0006 rule 7 |
| A sealed file | The card's name and part of its digest. The ceremony record names the current one. | 0006 rule 31; 0003 rule 23 |

A name that does not carry its identity is a road not taken: two copies of a bundle could then hold two contents under one name, and a join could no longer only add files ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), roads not taken).

## Names

A name of a file or a folder in a bundle holds only the ASCII letters `A` to `Z` and `a` to `z`, the digits `0` to `9`, the dot, the hyphen and the underscore ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 38). A name of only these characters has one spelling on every system. No letter looks like another, no accented letter has two forms, and no system folds the case of a letter in another way.

ritueel refuses any other name before it touches the file system, so a refused name leaves nothing behind. The writer checks every element of a path, and every name of a file in a set.

| Refused | Example | Reason |
|---|---|---|
| A byte that is not one of the characters above: a space, a control code, a separator, a character of another script, a byte that is not UTF-8. | `plan 1`, `plan:1`, `a\b`, `é` | A name stays plain ASCII, and the stick's file system cannot hold some of these characters. A drive name such as `C:x` is refused by the colon. |
| An empty name, `.` or `..`. A path with an empty element, with a leading or a trailing separator is refused too. | `..`, `a//b`, `dir/` | A workstation's file system gives these names another meaning. |
| A name longer than 255 bytes. | 256 times `a` | A workstation's file system and exFAT hold at most 255 characters in a name. |
| A device name of Windows: `CON`, `PRN`, `AUX`, `NUL`, `COM1` to `COM9`, `LPT1` to `LPT9`. The part before the first dot is compared, in any case. | `aux`, `Nul.json`, `com1.txt` | A Windows system cannot open a file with such a name. |
| A name that ends with a dot. | `notes.` | Windows removes the dot, and the Linux driver of exFAT removes it by default, so the name on the stick is not the name asked for. |
| A name to be written that starts with the prefix of a temporary name (`.rt-`, [record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 39), in any case. This is any element of a path to be written, a folder on the way included, or the name of a file in a set. | `.RT-abc` | exFAT compares names without case, so the name could meet a temporary name that is in use. |
| Two names of one set that differ only by case. | `Plan.json` and `plan.JSON` | exFAT holds them as one name. |

A path to be read may name a temporary name, so that a reader can look at what a stop left behind. The other rules hold for a read as for a write.

The writer does not see the names that exist already, so a second name that differs only by case from an existing one, given in another call, is refused by the file system of the stick, and not by the writer. On a file system that tells the two names apart, both exist. The writer does not check the length of a whole path or the depth of the folders: the operating system refuses them, and the writer stops with that error.

A name that the holder chooses, a label, can be refused by these rules. The label must be checked when the holder types it, and the refusal must say why. It must not be left to the write. A label cannot hold a space or a letter of another script. The names of people and organisations live inside the files, not in the names of files.

## What join does

`ritueel join SOURCE` is one of the command words ([Commands](/reference/cli/)). Coming back from the stick is a join ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 35).

- It adds the files that one copy of a bundle has and the other lacks. It never merges text.
- It stops when one name has two contents, and when one request has two answers (record 0006, rule 35).
- Two ends of the history are a fork. A join adds both and shows the fork as a critical finding, in `status` and in `check history` (record 0006, rules 8 and 35).
- A join writes no ceremony record and changes no file. It only adds (record 0006, rule 36).
- After every join ritueel prints the end of the history ([below](/reference/bundle/#the-end-of-the-history)) (record 0006, rule 11).
- The refresh of the stick before a plan is run there ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md), rule 32) also only adds files, and skips the wanted files.
- Wanted files never go to the stick and never come back from it ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md), rule 30; [record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 5). The copies of the wanted files in a ceremony folder are copies and not wanted files; they travel with the plan (record 0006, rule 7).

:::note[Proposed]
These parts of a join are not decided and are fixed with the code ([issue #8](https://github.com/truvity/ritueel/issues/8)): the exit code of a join that stops (3); a join in both directions as one command, and a join that also refreshes the stick; the list of paths a join considers (the card maps in `seen/` are not joined; the read-only check builds them again); that the unit of a join is the file path, and that the answer says "older", "newer" or "fork".
:::

The repair of a fork is later ([issue #138](https://github.com/truvity/ritueel/issues/138)).

## The end of the history

- The end of the history is the ceremony record that no other ceremony record names ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 8).
- After every ceremony and every join ritueel prints it: the first eight characters of its digest, and the count of ceremony records (record 0006, rule 11).
- The holder keeps that print apart from the repository. It is advice and is not enforced (record 0006, rule 11). Ceremony records are not signed (record 0006, rule 8), so the eight characters are a check for the holder's eye and not a defence against an attacker. A record that was removed shows as an end before that ceremony and a lower count ([the hash chain](/reference/ceremony-record/#the-hash-chain)).
- The rest of the advice of rule 11 of record 0006 is also not enforced: keep the bundle in a git repository of its own, and back it up to a second remote. [Learn](/learn/the-history/) adds signed commits and review.
- The next signed root list carries the digest of the end of the history as `last_record_sha256`. It anchors the chain without another use of the root (record 0006, rules 8 and 16; [the root list](/reference/root-list/)).
- Whether `revoke` leaves a ceremony record and prints the end of the history is open ([record 0007](../decisions/0007-changing-and-losing-a-root.md), Proposed; [issue #141](https://github.com/truvity/ritueel/issues/141)).

## On the stick

A key that can be copied, such as a key file, is used only in the offline system, which boots from a USB stick; a test root is the exception. A root key on a card may also run there. A cloud root key always runs on the workstation, because the offline system has no network ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md), rules 22 to 24 and 29). The stick carries two extra partitions, the files partition and the [trace area](/reference/trace-area/), inside one extended partition, and ritueel defines their layout (record 0005, rules 30 and 36). The picture is on [the bundle and the USB stick](/how-it-works/bundle-and-stick/#the-usb-stick).

**The stick carries:** the ritueel program, in several versions and architectures; the bundles; the encrypted key files, beside the bundles and never inside one (record 0005, rule 30). The stick's copy of a bundle carries no wanted files (record 0005, rule 30). A saved plan travels inside the bundle with the exact copies of the wanted files it used (record 0005, rules 7 and 30).

**The stick does not carry:** wanted files, a plan made on the stick, or an adoption of a card (record 0005, rule 19). The partitions of AirgapOS are not touched; sector 0 of the stick gains the table entry of the extended partition (record 0005, rule 33).

**The run** is `ritueel apply PLAN`. It checks that the end of the history and the trust sequence still match those the plan was made against, and the person types the first eight characters of the plan's digest (record 0005, rule 13). When a plan is prepared online and the stick is present, ritueel refreshes the files partition first, and the plan records the digest of the program (record 0005, rule 32).

:::note[Proposed]
The names below are the smallest layout that serves the decision. They await the maintainer's word.

```text
RITUEEL/                          the files partition
├── ritueel/                      the program
│   ├── 0.1.0/
│   │   ├── linux-amd64/ritueel
│   │   └── linux-arm64/ritueel
│   └── 0.2.0/ …
├── bundles/                      several bundles, without their wanted files
│   ├── acme/                     roots/, requests/, history/<ceremony>/plan.json and wanted/, …
│   └── personal/
└── keys/                         the encrypted key files, one folder for each bundle
    └── personal/A.openpgp.key.age
```

- **`RITUEEL/`** is the files partition. AirgapOS's own partitions are not touched.
- **`ritueel/<version>/<system>-<arch>/ritueel`** holds the program, and nothing else, because it is one static file. The version comes first, so that the run can use the exact version that made the plan (record 0005, rule 35). The system and the architecture come second, so that several machines can use one stick.
- **`bundles/<name>/`** is a bundle copied without its wanted files, so the plan in its history and the bundle the plan was made from arrive together. It is a bundle that your workstation uses with `--dir`, with no second format.
- **`keys/<bundle>/`** holds the key files of that bundle. Key files are never inside a bundle, so a copy of a bundle cannot carry a key by accident. The folder has the name of the bundle.
- **The plan records the copy that made it** in the member `ritueel`: `{ "version", "os_arch", "sha256" }` ([the ceremony files](/reference/ceremony-record/)). The run is then `<stick>/ritueel/<version>/<system>-<arch>/ritueel --dir <stick>/bundles/acme apply history/<ceremony>/plan.json`.

The file system of the partition is exFAT ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md), rule 31). Not decided: the label of the partition, whether a checksum file sits beside each binary, and whether the `keys/` folder of a bundle may sit inside the parent of the bundle ([issue #30](https://github.com/truvity/ritueel/issues/30)).
:::

Not yet proven on hardware ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md); [issue #181](https://github.com/truvity/ritueel/issues/181) for the last two):

- that AirgapOS boots from a stick with such partitions and mounts the files partition;
- that a session of the offline system on real hardware makes the device nodes of both partitions and lets ritueel open the trace area as root (a virtual machine showed it);
- what Windows, macOS and a Linux desktop show for an extended partition that holds a partition with no file system.

## The wanted files

A person writes `ritueel.yaml` and one strict YAML file for each card, root and delegation. The further user IDs of a person's key are a wanted file too, `want/openpgp.yaml` (below). A person writes them only on the workstation ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 5). `new` writes the starter files ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md), rule 20). `want` opens one in `$EDITOR` and writes only what the person saves ([Commands](/reference/cli/)).

- **Strict YAML** (record 0006, rule 5): one document in a file, no anchors, no merge keys, no repeated keys, UTF-8 with LF, no byte order mark, no tags, no aliases, and an unknown key is an error. An object name is lower-case letters, digits and hyphens, 1 to 63 characters.
- **The digest** of a wanted file is the SHA-256 of the bytes as stored, so `sha256sum` gives the same value. The plan lists the wanted files it used by digest ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md), rule 7). Two files with one meaning have two digests. This is accepted (record 0005, rule 6).
- **The name** of an object is the name of its file without `.yaml`. A card's file is named by a name the holder gives, not by its serial (record 0006, rule 5).
- **A leftover temporary name** in `want/roots`, `want/delegations` or `want/cards`, a name that starts with `.rt-` in any case and of any kind of entry, is skipped when the folder is listed: it is not read, it is no error and it does not count toward the limit of 1,000 names (record 0006, rule 45).
- **A deleted line or file** retires, revokes and removes nothing, and `status` shows it as a finding. The history wins over a wanted file (record 0005, rule 5). The name of the finding is fixed with the code. A wanted file that fails its check stops `apply` before anything is written (record 0005, rule 19).

| File | One for each | Holds | Decided by |
|---|---|---|---|
| `ritueel.yaml` | bundle | The settings ([below](/reference/bundle/#ritueelyaml)). | [0006](../decisions/0006-bundle-history-and-trust-files.md) rule 5 |
| `want/cards/NAME.yaml` | card | The card's serial and kind, which is `root`, `day-to-day`, `server` or `rehearsal` and never changes; the applications the bundle uses; and the rows of other bundles that the card declares ([the card file](/reference/cards/#the-card-file-wantcardsnameyaml)). | [0003](../decisions/0003-root-cards.md) rules 5, 10 and 11 |
| `want/roots/NAME.yaml` | root | The kind of the root (X.509, OpenPGP or SSH CA), the revocation reasons to keep ready, and whether it is a test root. The OpenPGP root of a personal bundle also holds `encryption` (`true` or `false`), with `encryption: true` the optional `encryption_generation` (a whole number from 1, and 1 when absent; a higher number makes `apply` [make a new encryption key](/reference/personal-openpgp/#the-encryption-key)), and `keys`: 1 to 8 entries, each with a `label` (one letter, `A` to `Z`), the `role` `adopted`, the `fingerprint` (40 hexadecimal digits) and `valid_until` (a quoted day such as `"2029-11-26"`: the key expires at 00:00 UTC of that day, which is after now and at most 36 months ahead). At most one key is adopted. The two keys of a company's root born on root cards are listed in `ritueel.yaml` as `root_keys`, not in a root file. Keys of other roots are not built. A personal root file also takes the roles `published` and `standby` and the key members `card`, `replaces`, `overlap_until`, `retire_on`, `retire_reason` and `user_ids` (the user IDs of that key, the first one primary; [record 0008](../decisions/0008-a-persons-own-key.md), rule 20). `replaces: none` says that the person had no key before; then there is no adopted key and no `overlap_until` ([with no earlier key](/reference/personal-openpgp/#with-no-earlier-key)). At the adopted key, `retire_on` and `retire_reason` give another day than `overlap_until` for [its end as superseded](/reference/cli/#end-the-main-key-that-you-brought-along). A second entry of the role `published` may stand for the key that [a new pair](/reference/personal-openpgp/#a-new-pair-of-main-keys) replaces: the other names it in `replaces`, and it takes `retire_on` and `retire_reason` in the same way. `apply` ends no main key of a person. | [0007](../decisions/0007-changing-and-losing-a-root.md) rules 3, 5, 6, 10, 21 and 23; [0005](../decisions/0005-a-ceremony-and-where-it-runs.md) rules 4, 20 and 26 |
| `want/delegations/NAME.yaml` | delegation | The type (`x509-intermediate`, `openpgp-subkey` or `ssh-ca-key`), the root it is under, and its limits ([below](/reference/bundle/#a-delegation-file)); in a personal bundle also the card that holds the key. A delegation is a declared name under a root for a key that does daily work. | [0006](../decisions/0006-bundle-history-and-trust-files.md) rule 27; [0008](../decisions/0008-a-persons-own-key.md) rule 9 |
| `want/openpgp.yaml` | personal bundle | The further user IDs of the person's key (the file is optional): `user_ids`, at most 16 entries (at most 8 that do not retire), each with a `name` (as `person.name`), an `address` (one bare address) and an optional `retire: true`, which retires that user ID. The person of `ritueel.yaml` is the one primary user ID and is not written here; no user ID is written twice. | [0008](../decisions/0008-a-persons-own-key.md) rule 16 (that a person edits the user IDs) |

The rules a request is checked against are split between `policy` in `ritueel.yaml` and each delegation's file. A card file never holds another bundle's name: a row of another bundle is declared in `other_rows`. A test root is marked with `test: true` in its root file, which `ritueel new --test-root` writes.

### The wanted files during the overlap

This is what a personal bundle wants while the adopted primary and the published one overlap ([record 0008](../decisions/0008-a-persons-own-key.md), rules 19 to 30). The old files stay, and the new ones stand beside them.

```yaml
# want/roots/openpgp.yaml
version: 1
kind: openpgp
encryption: true
encryption_generation: 2   # one higher than before
keys:
  - {label: A, role: adopted, fingerprint: "89abcdef0123456789abcdef0123456789abcdef", valid_until: "2029-11-26"}
  - {label: B, role: published, card: root-1, replaces: A, overlap_until: "2027-06-30", user_ids: [ben@example.com]}
  - {label: C, role: standby, card: root-2, user_ids: [ben@example.com]}
```

| File | What it is | In the overlap |
|---|---|---|
| `want/cards/day-ben.yaml` | The old day-to-day card | Unchanged. |
| `want/delegations/daily.yaml`, `ssh.yaml` | Its keys, with `card: day-ben` | Unchanged. |
| `want/cards/root-1.yaml`, `root-2.yaml` | The root cards, of the kind `root` | Added for the birth. |
| `want/cards/day-ben-2.yaml` | The new day-to-day card | Added. |
| `want/delegations/daily-2.yaml`, `ssh-2.yaml` | Its keys, with `card: day-ben-2` and `touch` | Added, under new names. |

The names are examples. ritueel writes nothing to the old card.

When [a new pair of main keys](/reference/personal-openpgp/#a-new-pair-of-main-keys) replaces `B` and `C`, the file is the same with other labels: `D` is published and `replaces: B`, and `E` is the standby. The entries of `A` and `C` go, and that of `B` may stay.

## A key for software

A project or a company that signs releases has a GPG key whose two main keys live on two root cards: the published key and its standby. `ritueel new --template software DIR` writes its starter files, and `apply` makes the keys. It starts with no earlier key.

The files that ritueel writes say that the key is for software, with `for_software: true`: `main_key_birth` of the plan, the ceremony record and the `root.json` of both keys. Only `true` exists, and it stands only with no earlier key. ritueel reads it from there and from nothing else: a person whose name looks like that of a release key stays a person. `check history` refuses a bundle whose record and `root.json` disagree. With it, each key has exactly the one user ID below.

The wanted files have no member of their own for it:

- `ritueel.yaml` is not of the kind `personal`. It has `name` and `release_address`, no `root_keys` and not `certificate_only`.
- There is one root file, `want/roots/openpgp.yaml`, of the kind `openpgp`, with one key of the role `published` and `replaces: none`, and one of the role `standby`. Each names a root card. The `user_ids` of each are exactly the release address.
- The user ID of each key is `NAME Release Root LABEL <ADDRESS>`, with ` (TEST ONLY)` before the address for a test key. It names no person.

The trust set holds the public certificate of each key, binary and armoured, and [`keyring.gpg`](/reference/keyring-package/#the-keyring-file-of-a-key-for-software) with both. The plan and the ceremony record are version 2.

### The signing key

A release is signed by a signing subkey below the published key, never by a main key. After the birth, write a delegation in `want/delegations/` with `type: openpgp-subkey`, `capability: sign`, `card` (a card file of the kind `day-to-day`, or `rehearsal` for a test key) and `touch`, as [a person does](/reference/personal-openpgp/), and add `openpgp-card` to `policy.stores`. `apply` sets up the card, the card makes the key and signs its cross-signature, and the root card of the published key binds it. The keyring file then holds the subkey.

- A card holds one signing subkey of the bundle. A new one is a new delegation with a new name, on another card. It can be bound while the old one still works.
- `ritueel revoke --card NAME` ends the subkey of a card. The keyring file keeps it, with its revocation.
- [The yearly renewal](/reference/ceremony-record/#a-renewal) of `apply` renews the binding of the subkey and the certification of the standby, and extends the published key when they would end after it. A published key whose own end is less than 4 months away is extended also with nothing below it due. The standby key is extended by its own card, with `apply --with CARD`, about once in two years.
- A signing key is a signing subkey only: no encryption and no authentication subkey.

Not built yet: a signing key in a key file or in another cloud key service than AWS KMS; replacing and revoking a main key; a new standby; publishing.

### A signing key in AWS KMS

*Built, and tested on simulated cards and a made-up service only. It was never run against the real AWS KMS.*

A release workflow with no person there can sign with a key in AWS KMS. The key is made in the service and never leaves it. ritueel takes no key from outside. After the birth of the main keys, add `aws-kms` to `policy.stores` and write the key into `signing_keys` of `ritueel.yaml`. It has no delegation file.

```yaml
signing_keys:
  - name: release-2027-01
    store: aws-kms
    account: "111122223333"
    region: eu-west-1
    admin_role: arn:aws:iam::111122223333:role/release-key-admin
    signing_role: arn:aws:iam::111122223333:role/release-signer
    deletion_role: arn:aws:iam::111122223333:role/release-key-deletion
```

| Member | Meaning |
|---|---|
| `name` | The name of the signing key, as that of a delegation file. No other delegation has it. |
| `store` | `aws-kms`. |
| `account`, `region` | Where the key is made. It is in one Region and has no copy. |
| `admin_role` | The role whose session you give to `apply`. It makes the key and signs with it once, in that ceremony. |
| `signing_role` | The role that [the release workflow takes](/reference/signing-role/). It is the only one that signs afterwards. Each key has its own. |
| `deletion_role` | The role that may schedule the deletion of the key. ritueel never takes it. |

All members are required. The three roles are different roles of the account. You make them before the ceremony: AWS refuses a key policy that names a role that does not exist.

**Rights of the roles.** The admin role needs two rights in its own IAM policy: `kms:CreateKey`, and `kms:TagResource` for the tags that are given in that call. Every other call of the ceremony is allowed by the [key policy](/reference/bundle/#the-key-policy-of-a-signing-key). The signing role and the deletion role need no right on the key in their own IAM policies.

`ritueel app` and `ritueel keys make software` write this entry for you and run the same ceremony, for a software key on two root cards. "Add a signing key" on the page of a key does it later.

`ritueel apply --admin-profile NAME` makes one key in one ceremony. `NAME` is the AWS profile of the admin role. Without the flag, the standard places of AWS give the session. The plan shows the account, the Region, the roles and the digest of the key policy. After your yes:

1. AWS KMS makes the key, with a policy under which only the admin role signs.
2. The key signs that it belongs to the published key (the back signature).
3. The key policy is replaced: under the final one only the signing role signs. A new key policy reaches the servers of AWS one after the other. Mostly that takes seconds, and in some cases several minutes. So ritueel asks AWS KMS with trials (`Sign` with `DryRun`) until the admin role was refused at least five times in a row, over at least ten seconds. A trial makes no signature. When that does not come within five minutes, ritueel stops and names the key. Then it reads the key, its policy and its tags back.
4. The root card of the published key signs for the key, with one touch, and the keyring file holds it.

Then give the workflow the ARN and the fingerprint for [`ritueel sign release`](/reference/cli/#sign-a-release). `status` prints both.

**Look in the audit trail before the first release.** From step 1 until every server of AWS has the final policy, whoever has a session of the admin role can sign with the key. The trials of step 3 make it likely that this has ended, and they do not prove it. ritueel sees only its own signature. So look in the audit trail of the account for every `Sign` with this key, by any role or user:

- Exactly one is right: the one that the admin role made in the ceremony.
- The trials stand beside it. They have `DryRun` in their request and made no signature.
- The audit trail can be some minutes late. When the one `Sign` is not there yet, look again later.
- When there is another `Sign`, or when none comes, do not use the key. Revoke it with `ritueel revoke --lost FINGERPRINT`, and write an entry with a new name for the next key.

`apply` says this after the root card signed, with the ARN and the fingerprint.

**After a stop.** Run `close`, then `apply` again. When the finished request stands in `requests/<name>/`, `apply` binds that key and makes no other. When it does not, that key is never used: `close` names it, or says what to look for in the account, and `apply` makes another one. Both keys then have the same description, because it holds the name of the entry. The tag `ritueel:openpgp-created` tells them apart: its value is the time of the ceremony that asked for the key. So look for the description and all the tags that `close` gives, and never delete the key that `status` names. An entry with a new name gives the next key another description: `ritueel app` and `ritueel keys make software` do that by themselves. When AWS refused to make the key, no key is there, and the run that stopped says so. A `close` that you run later cannot tell that from an answer that was lost. ritueel deletes no key. Let the deletion role schedule the deletion of a key that is not used, with a waiting period of 30 days.

`apply` binds the key of a finished request only when the history of the bundle has a closed ceremony that made it, for the same entry, account, Region and roles. It refuses a request that was copied from another bundle.

**This does not protect against somebody who can also write the history.** The records of the history name each other by their digests, and nobody signs them. Whoever can write in the bundle and make a key in the account can write a stopped ceremony that never took place, with a key that they used before. ritueel cannot see that, and `check history` finds nothing wrong. You can see it. So before you confirm the plan of a key that stands:

- The plan names the stopped ceremony that made the key. If you did not stop this ceremony, do not confirm.
- The audit trail of the account must show one `CreateKey` for this ARN, by the admin role, at the time of that ceremony.
- It must show exactly one `Sign` with the key, by the admin role in that ceremony, and none by anybody else.
- When it shows anything else, do not confirm. Take the folder `requests/<name>/` away: the next `apply` makes a key of its own.

When the entry or the key was changed or the key was deleted since, `apply` says what differs. Put the entry back as it was. Or give it a new name: `apply` then makes another key, and names the one that is left.

**Later.** The yearly renewal of `apply` renews the binding with the root card, and asks AWS nothing. To replace the key, write a second entry with a new name and a new signing role. Both work until you end the old one.

**Its end.** `ritueel revoke --lost FINGERPRINT` or `--unused FINGERPRINT` revokes the subkey with the root card. The key itself stays in AWS KMS. Take the signing role away from the workflow first, and then have the key deleted. After that, take the entry out of `signing_keys`.

ritueel changes no key policy after the ceremony, and it does not look again whether someone else did. The admin role can write another policy. Set an alarm on that in the audit trail of the account.

A person's own GPG key has no such key: `signing_keys` is refused in a personal bundle, and in the bundle of a certificate root.

#### Never delete and make again one of the three roles

AWS keeps a role in a key policy by an inner id, and not by its name. A role that is deleted and made again with the same name is another role, and the key policy does not know it. The key policy names no other way in: it has no statement for the account. So change what a role may do and who may take it, but never delete the role while the key stands. When one is lost:

| Lost role | What still works | What to do |
|---|---|---|
| `signing_role` | Nobody signs with the key. | Write a new entry with a new name and a new signing role, and run `apply`. Revoke the old key with `--unused`, and have it deleted. |
| `deletion_role` | The key signs, and nobody can end it. | The admin role can write a key policy that names a new deletion role. ritueel does not do this. For the next key, write the new role into a new entry. |
| `admin_role` | The key signs, and the deletion role can end it. Nobody can change its policy or stop its deletion. | Write a new entry with a new name and a new admin role, and run `apply`. Then revoke the old key with `--unused`, and have it deleted. |

#### The key policy of a signing key

ritueel writes two key policies, one after the other. The one of the birth has the id `ritueel-signing-key-birth`, the final one `ritueel-signing-key`. They differ in the id and in who signs, and in nothing else.

| Statement | Who | What it allows |
|---|---|---|
| Read | the admin role | `DescribeKey`, `GetPublicKey`, `GetKeyPolicy`, `ListResourceTags`, `ListGrants` |
| Read to sign | the signing role | `DescribeKey`, `GetPublicKey` |
| Sign | at the birth the admin role, afterwards the signing role | `Sign`, only when `kms:SigningAlgorithm` is `ECDSA_SHA_384` and `kms:MessageType` is `DIGEST` |
| Manage | the admin role | `PutKeyPolicy`, `TagResource`, `DisableKey`, `EnableKey` |
| Delete | the deletion role | `ScheduleKeyDeletion` |
| Cancel a deletion | the admin role | `CancelKeyDeletion` |
| Deny grants | everyone | denies `CreateGrant`, `RetireGrant`, `RevokeGrant` |

It differs from [the key policy of a root key](/reference/kms-root/#the-key-policy) on purpose:

- The admin role signs once, at the birth. A root key never lets its admin role sign. A signing key has to say itself that it belongs to the main key, and no other role is there at the birth to ask for that.
- There is no break-glass role and no statement about replicas. The key is a key of one Region, and AWS can make no replica of it. A lost signing key is replaced by a new one.
- The signing role reads less: not the policy, the tags or the grants. A workflow has no use for them.

## `ritueel.yaml`

A person writes it; `new` makes the starter file. An unknown key is an error, as in the contract. It holds settings only. Each delegation has its own file ([above](/reference/bundle/#the-wanted-files)).

```yaml
version: 1
name: Example                    # in the root keys' subjects and user IDs
release_address: release@example.com
policy:
  stores: [piv, openpgp-card, aws-kms]
  min_firmware: 5.7.4
  pin_policy: [once, always]
  require_name_constraints: true
  validity_months: 13
keyring:
  license: CC0-1.0
```

| Key | Meaning |
|---|---|
| `version` | `1`. |
| `name` | 1 to 45 characters: the ASCII letters `A` to `Z` and `a` to `z`, the digits, single spaces and hyphens, with no space at the start or the end. It names the root keys and their primaries ([below](/reference/bundle/#the-root-certificate)). The limit of 45 keeps the common name of a root key within the 64 characters that RFC 5280 allows: the name, ` Root ` and the label add 7 characters, and a test root key adds ` (TEST ONLY)`, 12 more, so one number holds for both and a name that is too long fails early, when `ritueel.yaml` is read, and not at the ceremony. The characters are limited so that no letter of another script and no invisible character can make two names look alike. |
| `release_address` | Required in a company bundle, with or without an OpenPGP root. Only a bundle with `certificate_only: true` has none, and there it is refused. The address in every primary's user ID: the project's release identity, never a person's ([record 0009](../decisions/0009-release-keys-and-the-keyring.md)). |
| `policy` | The rules every request is checked against: `stores`, `min_firmware`, `pin_policy`, `require_name_constraints` and `validity_months`, with the meanings of the [reference policy](/reference/hand-off-contract/#what-the-certifier-checks). All five are required. `require_name_constraints` must be `true`: a policy cannot switch the name-constraints rule off. |
| `kind` | Optional. `personal` for a person's own OpenPGP key; absent for a company bundle. A personal bundle has `person` instead of `name` and `release_address`, refuses `aws_kms` and `keyring`, and has the stores `piv` (the primaries born on root cards), `openpgp-card` and `software` only. Its starter holds an example person, which is refused until the person replaces it ([personal OpenPGP](/reference/personal-openpgp/)). |
| `person` | Only with `kind: personal`: `name` and `address` (one bare address). The name has 1 to 64 characters: letters, digits, spaces, periods, apostrophes and hyphens. It starts with a letter or a digit, has no space at the end and no two spaces in a row. The letters are Latin, Greek or Cyrillic, such as é or ж, and one name uses one script. Refused are a Greek or Cyrillic name made only of letters that look Latin, an accent that is a character of its own, and every other script and sign. |
| `aws_kms` | Optional, from M4; required when a root key's key store is `aws-kms`. The root account, the two Regions and the roles ([the block](/reference/kms-root/#ritueelyaml)). |
| `root_keys` | Optional, company bundle only. The keys of a company's root that are born on root cards: a list of `{ label, card }` ([the guide](../guides/company-root-on-two-cards.md)), two at the birth. A third entry, or a new label in the place of a revoked key, asks for one more key ([adding a root key](/reference/transitions/#adding-a-root-key)). An entry that replaces another also has `replaces`, the label of that other entry, and `overlap_until`, the quoted day, in UTC, on which the holder wants that done. An entry whose key is to end on another day, or with no key in its place, has `retire_on`, a quoted day too, and `retire_reason`, 1 to 128 characters of printable ASCII, which the plan records ([retiring a root key](/reference/transitions/#retiring-a-root-key)). After the end the entry and the card file of the ended key may stay or go, also while `replaces` of another entry still names that key, and `root_keys` may then hold one entry. `replaces` and `overlap_until` of a key that is made say what its ceremony recorded, or a later day. Another thing there holds the end of the key and the adding of a key, and `status` says so; a renewal and a request go on. |
| `signing_keys` | Optional, only for [a key for software](/reference/bundle/#a-key-for-software): its signing keys in AWS KMS, 1 to 16 entries ([the members](/reference/bundle/#a-signing-key-in-aws-kms)). |
| `certificate_only` | Optional, with `root_keys`: `true` asks for a certificate root, which has no GPG release key ([record 0019](../decisions/0019-a-gpg-key-and-a-certificate-root-are-two-ways.md), rules 1 to 3). `release_address` and `want/roots/openpgp.yaml` are then refused. Without this member a bundle with no `want/roots/openpgp.yaml` is refused: nothing that is missing makes a certificate root. The birth fixes the choice, and a later change of it is refused. |
| `backup_recovery` | Optional, with `root_keys`: `true` gives each card a backup recovery key, and makes the recovery pair in software. |
| `software_recovery_pair` | Optional, with `backup_recovery: true`: the [label](/reference/recovery-software/#the-label) of a recovery pair in software that was made before. The birth takes that pair over and makes none ([the guide](../guides/company-root-on-two-cards.md)). |
| `keyring` | Not fixed; no record has this member. The program checks `license` and nothing reads it. `license` would be the SPDX identifier written into the `.rpm`, which the release pipeline builds ([record 0009](../decisions/0009-release-keys-and-the-keyring.md), rule 22): the holder's choice, which ritueel does not default ([the keyring package](/reference/keyring-package/)). |
| `keyservers` | Decided in [record 0014](../decisions/0014-ritueel-knows-two-keyservers.md); the name of the block and of its members is proposed. The keyservers `ritueel keys publish` may send the public OpenPGP key to, one entry for each server (an address and the kind, the keys.openpgp.org interface or HKP). Without the block ritueel knows keys.openpgp.org and keyserver.ubuntu.com; a block replaces them as a whole, and an empty one means that nothing is sent. Every send needs a typed confirmation. It is not in the schema below until its names are decided. |

The schema, in JSON Schema (draft 2020-12). The code does not ship it or run it: it checks the file with its own tables of members, and a test compares the member names, the required members, the enum values and `additionalProperties: false` of those tables with this schema. The schema does not list `root_keys`, `signing_keys`, `certificate_only`, `backup_recovery` and `software_recovery_pair`. The program accepts them in a company bundle, with the shape of the block after the schema or, for `signing_keys`, of [its table](/reference/bundle/#a-signing-key-in-aws-kms), and `release_address` is absent with `certificate_only: true`:

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["version", "policy"],
  "allOf": [
    { "if": { "required": ["kind"] },
      "then": { "required": ["person"], "not": { "anyOf": [{ "required": ["name"] }, { "required": ["release_address"] }] } },
      "else": { "required": ["name"] } },
    { "if": { "required": ["certificate_only"], "properties": { "certificate_only": { "const": true } } },
      "then": { "not": { "required": ["release_address"] } },
      "else": { "if": { "not": { "required": ["kind"] } }, "then": { "required": ["release_address"] } } }
  ],
  "properties": {
    "version": { "const": 1 },
    "kind": { "const": "personal" },
    "person": {
      "type": "object",
      "additionalProperties": false,
      "required": ["name", "address"],
      "properties": {
        "name": { "type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9 .'-]{0,63}$" },
        "address": { "type": "string", "format": "email" }
      }
    },
    "name": { "type": "string", "pattern": "^[A-Za-z0-9 -]{1,45}$" },
    "release_address": { "type": "string", "format": "email" },
    "policy": {
      "type": "object",
      "additionalProperties": false,
      "required": ["stores", "min_firmware", "pin_policy", "require_name_constraints", "validity_months"],
      "properties": {
        "stores": { "type": "array", "uniqueItems": true, "minItems": 1,
                    "items": { "enum": ["piv", "openpgp-card", "aws-kms", "software"] } },
        "min_firmware": { "type": "string", "pattern": "^[0-9]+\\.[0-9]+\\.[0-9]+$" },
        "pin_policy": { "type": "array", "uniqueItems": true, "minItems": 1,
                        "items": { "enum": ["never", "once", "always"] } },
        "require_name_constraints": { "const": true },
        "validity_months": { "type": "integer", "minimum": 1 }
      }
    },
    "keyring": {
      "type": "object",
      "additionalProperties": false,
      "properties": { "license": { "type": "string", "minLength": 1 } }
    },
    "aws_kms": {
      "type": "object",
      "additionalProperties": false,
      "required": ["account", "region", "replica_region", "admin_role", "ceremony_role"],
      "properties": {
        "account": { "type": "string", "pattern": "^[0-9]{12}$" },
        "region": { "type": "string", "minLength": 1 },
        "replica_region": { "type": "string", "minLength": 1 },
        "admin_role": { "type": "string", "pattern": "^arn:aws[a-z-]*:iam::[0-9]{12}:role/" },
        "ceremony_role": { "type": "string", "pattern": "^arn:aws[a-z-]*:iam::[0-9]{12}:role/" },
        "break_glass_role": { "type": "string", "pattern": "^arn:aws[a-z-]*:iam::[0-9]{12}:role/" },
        "deletion_role": { "type": "string", "pattern": "^arn:aws[a-z-]*:iam::[0-9]{12}:role/" }
      }
    }
  }
}
```

The members of a company bundle that the schema does not list:

```json
{
  "root_keys": {
    "type": "array", "minItems": 1, "maxItems": 8,
    "items": {
      "type": "object",
      "additionalProperties": false,
      "required": ["label"],
      "properties": {
        "label": { "type": "string", "pattern": "^[A-Z]$" },
        "card": { "type": "string" },
        "store": { "enum": ["aws-kms"] },
        "replaces": { "type": "string", "pattern": "^[A-Z]$" },
        "overlap_until": { "type": "string", "format": "date" },
        "retire_on": { "type": "string", "format": "date" },
        "retire_reason": { "type": "string", "pattern": "^[!-~]([ -~]{0,126}[!-~])?$" }
      }
    }
  },
  "certificate_only": { "type": "boolean" },
  "backup_recovery": { "type": "boolean" },
  "software_recovery_pair": { "type": "string", "pattern": "^[a-z2-7]{52}$" }
}
```

`software_recovery_pair` needs `backup_recovery: true`, and its last character is `a` or `q`, because the 52 characters hold 260 bits and a digest has 256. `backup_recovery` and `certificate_only: true` need `root_keys`, no label stands twice, the birth of a company's root on cards takes two entries, and a root on cards takes two or three. `replaces` and `overlap_until` stand together, in one entry at most, and not at the birth. While both keys sign, they say what the ceremony of the new key recorded: the same label, and the same day or a later one. For an earlier day, write `retire_on` at the key that ends. `retire_on` and `retire_reason` stand together, not at the birth, and not at a key in AWS KMS.

An entry of `root_keys` has `card` or `store`, and never both. `store: aws-kms` asks for the keys of [the cloud root](/reference/kms-root/). It is then the only entry. It needs the `aws_kms` block with its four roles and `aws-kms` in `policy.stores`, and it does not go with `backup_recovery`. Versions 0.1.0 and 0.2.0 refuse the member.

Four rules the schema does not state: the two Regions of `aws_kms` differ, its roles are in `account`, `break_glass_role` and `deletion_role` stand together or not at all, and a `name` has no space at its start or its end and no two spaces in a row. ritueel checks all four when it reads the file.

### A delegation file

`want/delegations/NAME.yaml` declares one delegation: a declared name under a root for a key that does daily work ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 27). A request under no declared delegation is refused with the code `policy` ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md), rule 19). `NAME` is the `NAME` of the commands: lower-case letters, digits and hyphens, 1 to 63 characters.

```yaml
version: 1
type: x509-intermediate
root: acme-tls
permitted_uri_hosts: [example.com]
permitted_dns_names: [example.com]
```

```yaml
version: 1
type: openpgp-subkey
root: acme-release
capability: sign
kms_read_roles:
  "111122223333": arn:aws:iam::111122223333:role/example-certifier-read
```

```yaml
version: 1
type: ssh-ca-key
root: acme-ssh
use: user
```

A service whose program writes a request without a proof ([a plain request](/reference/hand-off-contract/#plain-requests)):

```yaml
version: 1
type: x509-intermediate
root: acme-tls
permitted_dns_names: [internal.example.com]
plain_request: true
certificates_for: servers
```

| Key | Meaning |
|---|---|
| `version` | `1`. |
| `type` | `x509-intermediate`, `openpgp-subkey` or `ssh-ca-key`. |
| `root` | The name of the root the delegation is under: a file in `want/roots/`, of the kind the type needs. |
| `permitted_uri_hosts` | For `x509-intermediate`: the URI constraints a request's name constraints may hold, each a host or a period and a domain, in the form of [the contract](/reference/hand-off-contract/#the-request). A permitted URI constraint is inside the policy only when it equals an entry. |
| `permitted_dns_names` | For `x509-intermediate`: the DNS names a request's name constraints may hold, each in the form of the contract. A permitted DNS name is inside the policy only when it equals an entry. **Not decided:** excluded DNS subtrees and excluded IP ranges, except every IP address, which the [hand-off contract](/reference/hand-off-contract/#what-the-certifier-checks) accepts in a request ([issue #9](https://github.com/truvity/ritueel/issues/9)). |
| `permitted_ip_ranges` | For `x509-intermediate`: the IP ranges a request's name constraints may permit, each an IPv4 or IPv6 prefix such as `192.0.2.0/24` or `2001:db8::/32`. No bit is set beyond the prefix length, so one address is `/32` or `/128`. IPv6 is written in lower case and in its shortest form (RFC 5952). An IPv4 address is not written as IPv6. A permitted range is inside the policy only when it equals an entry: a range inside an entry is refused. Ranges do not count as names: the delegation still needs a URI host or a DNS name. With `plain_request: true` the ranges are the limits of the certificate and have [one written form](/reference/hand-off-contract/#ranges-of-ip-addresses). |
| `plain_request` | For `x509-intermediate`, optional: `true` takes a request without a proof file ([a plain request](/reference/hand-off-contract/#plain-requests)). `false` is the same as no member: a missing proof is refused. With `true`, the three lists above are not what the request may hold. They are the limits that ritueel writes into the certificate, and at least one DNS name is needed. |
| `certificates_for` | Needed with `plain_request: true`, and refused without it: `servers`, `clients` or `both`. It says what the certificates of this service may be used for. A request with a proof whose purposes are wider is refused too. |
| `capability` | For `openpgp-subkey`: `sign` or `authenticate`, required. A request for another capability is refused with `policy`; the subkey is bound with this one's key flag ([the contract](/reference/hand-off-contract/#openpgp-subkey)). |
| `use` | For `ssh-ca-key`: `user` or `host`, required. A request for another `use` is refused with `policy`; the key is listed with this use ([the contract](/reference/hand-off-contract/#ssh-ca-key)). |
| `kms_read_roles` | For a requester's KMS key in another account: the read-only role to assume, by account ([the contract](/reference/hand-off-contract/#aws-kms)). The role is never taken from a request. Refused in a personal bundle. |
| `card` | For `openpgp-subkey` in a personal bundle, required: the name of the card file (`want/cards/NAME.yaml`) of the card that holds the key; a day-to-day card, or, for a [test key](/reference/personal-openpgp/#a-test-key), a rehearsal card and no other, that lists the application `openpgp`. One delegation is one key: one card and one capability, and a card has a capability once. A personal bundle holds at most 16 delegations, all `openpgp-subkey`. Refused in any other delegation. |
| `touch` | For `openpgp-subkey` in a personal bundle, optional: what the card asks for when a key that ritueel makes on it is used. `on` is a touch at each use, `off` is none, and `cached` is a touch that also serves the uses shortly after it. When the member is absent, nothing is said about the setting. It is the holder's choice for each key. Choose `on` for a key that reaches production, also by SSH ([record 0008](../decisions/0008-a-persons-own-key.md), rule 11). It is refused when `policy.stores` does not list `openpgp-card`, and in any other delegation. For a subkey made elsewhere, `ritueel apply` holds the attestation of its card to the member: another setting is refused with `policy`, and so is a key in a file. It changes nothing on that card. With no request, the member makes `apply --plan-only` [plan a key that the card makes](/reference/personal-openpgp/#the-plan-of-a-key-that-a-card-makes); the run is not built. |

A test vector's configuration in `testdata/hand-off/v1/manifest.json` is the `policy` block together with the one delegation's members its requests are for: the `permitted_uri_hosts`, `permitted_dns_names`, `permitted_ip_ranges` and `kms_read_roles` there are that delegation's.

The rules are split between `policy` and the delegation file: the contract says the policy lists the rules **for the requester**. The schema of the file:

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["version", "type", "root"],
  "properties": {
    "version": { "const": 1 },
    "type": { "enum": ["x509-intermediate", "openpgp-subkey", "ssh-ca-key"] },
    "root": { "type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,62}$" },
    "capability": { "enum": ["sign", "authenticate"] },
    "use": { "enum": ["user", "host"] },
    "permitted_uri_hosts": { "type": "array", "uniqueItems": true, "items": { "type": "string" } },
    "permitted_dns_names": { "type": "array", "uniqueItems": true, "items": { "type": "string" } },
    "permitted_ip_ranges": { "type": "array", "uniqueItems": true, "items": { "type": "string" } },
    "plain_request": { "type": "boolean" },
    "certificates_for": { "enum": ["servers", "clients", "both"] },
    "kms_read_roles": { "type": "object", "propertyNames": { "pattern": "^[0-9]{12}$" },
                        "additionalProperties": { "type": "string", "pattern": "^arn:aws[a-z-]*:iam::[0-9]{12}:role/" } },
    "card": { "type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,62}$" },
    "touch": { "enum": ["on", "off", "cached"] }
  }
}
```

ritueel reads the plain words `on` and `off` as text. Some other YAML tools read them as true and false; `"on"` in quotes is the same to all of them.

Seven rules the schema cannot state: a delegation name is unique, which its file name guarantees; a name that begins with `break-glass-` is refused, because the SSH CA key list uses those for the break-glass keys; an `x509-intermediate` has an entry in `permitted_uri_hosts` or in `permitted_dns_names` (at least one of the two) when `require_name_constraints` is true; `plain_request` and `certificates_for` stand only in an `x509-intermediate`, and `plain_request: true` stands together with `certificates_for` and a DNS name; an `openpgp-subkey` has `capability`, and `card` in a personal bundle; `touch` stands only in an `openpgp-subkey` of a personal bundle whose policy lists the store `openpgp-card`; an `ssh-ca-key` has `use` and no other key of the type. A delegation under no root is an error. ritueel checks all of them when it reads the file.

## `root.json`

`roots/<label>/root.json` is one canonical JSON object ([the common rules](/reference/ceremony-record/#common-rules)). The ceremony that makes the key writes it once, and nothing changes it after ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 31).

A key is active, retired or revoked ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 3); which one is read from the ceremony records and the newest root list, not from this file. What a key replaces, and until when, is a wanted field (record 0007, rules 3 and 5). Root state as files is later.

The first `apply` of an X.509 test root writes `version`, `label`, `store`, `test`, `created_at`, `x509_spki_sha256` and `removal_sha256`. `removal_sha256` is the SHA-256 of the text of the removal authorisation, as stored. The other members are written by later ceremonies. A key that has an OpenPGP primary is written with `openpgp_fingerprint`, `openpgp_created` and `revocations` as well, and the members are in the canonical order; a file for an X.509 key alone has none of the three, and its bytes are the same as before. The adoption of a person's own key writes `version`, `label`, `store` (`software`), `created_at` (the time of its ceremony), `openpgp_fingerprint`, `openpgp_created` (the creation time of the key itself), `revocations` and `adopted`, and no `test`, `x509_spki_sha256` or `removal_sha256`.

| Member | Meaning |
|---|---|
| `version` | `1`, and `2` for a file with `certificate_only`, `no_earlier_key` or `for_software`, for a company's root in AWS KMS, and for that of an [added root key](/reference/ceremony-record/#an-added-root-key). Versions 0.1.0 and 0.2.0 refuse version 2. |
| `label` | The label of the root key: one upper-case letter, `A` for the first key and `B` for the second key when the first `apply` makes two keys, then the next free letter for each key added, whatever its key store. It never names the key store, is unique inside its bundle and is never reused. What a label names across roots is open ([issue #137](https://github.com/truvity/ritueel/issues/137)). |
| `store` | `software`, `piv` or `aws-kms`. |
| `test` | True for a test root key, or a test key of a person. Set at birth and never changed; a real root never becomes a test root ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md), rule 26). |
| `created_at` | When the key was made: the time of its ceremony. |
| `x509_spki_sha256` | The pin of the X.509 root key. |
| `openpgp_fingerprint` | The primary's fingerprint. Present when the bundle has an OpenPGP root. |
| `openpgp_created` | The OpenPGP creation time of the primary, which fixes its fingerprint and is on no card ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 10). Present with the fingerprint. |
| `revocations` | An object from reason to the SHA-256 of the binary packet of that revocation signature, which is stored elsewhere ([revocation material](/reference/revocation-material/)); for an adopted key the signature is in the key directory, in an encrypted file. It is present exactly when `openpgp_fingerprint` is, and a file with one and not the other is refused. It holds `compromised` and `superseded`, and `retired` and `no-reason` when the holder asked for them; no other reason, and no value that is not a digest. An empty object is refused. |
| `removal_sha256` | The SHA-256 of the key's removal authorisation, which is stored elsewhere with the revocation signatures ([revocation material](/reference/revocation-material/#the-removal-authorisation)). Absent in a personal bundle. |
| `adopted` | True for an OpenPGP primary adopted as it was ([record 0008](../decisions/0008-a-persons-own-key.md)): a software key with an OpenPGP fingerprint, its creation time and its revocations, and neither `x509_spki_sha256` nor `removal_sha256`. It has `test` when it is a test key. The reader refuses `adopted` with any other store, so a cloud key that ritueel adopts instead of creating ([record 0004](../decisions/0004-the-cloud-root.md)) is not written yet. Absent otherwise. |
| `certificate_only` | True for a company's key on a root card or in AWS KMS whose root is a certificate root: it has no `openpgp_fingerprint`, `openpgp_created` and `revocations`. Absent otherwise. |
| `store_ref` | For a key in `piv` or `aws-kms`; absent for `software`. For `piv`: `{ "serial", "row" }`, the card's serial and the key's row in the [slot map](../decisions/0003-root-cards.md); the slots follow from the built-in map. For `aws-kms`: `{ "x509_arn", "openpgp_arn", "ssh_arn" }`, the ARNs of the primary keys, one for each kind of root the bundle uses ([the cloud root](/reference/kms-root/#what-ritueel-creates)). |
| `vouched_by`, `vouches` | For a key added by a transition, from M4: the digests of the two vouch files as first made ([the transitions page](/reference/transitions/#in-rootjson)). |
| `no_earlier_key` | True for the published key of a person who had no key before, in place of `vouched_by` and `vouches`: no key certified it. Absent otherwise ([with no earlier key](/reference/personal-openpgp/#with-no-earlier-key)). |
| `for_software` | True for each main key of [a key for software](#a-key-for-software): the published key, beside `no_earlier_key`, and its standby, beside `vouched_by` and `vouches`. Absent otherwise. |

A company's key on a root card has `store` `piv` and `store_ref`, with a row from 3 to 6 (2 to 6 in a certificate root, whose bundle may have prepared its own cards). It has `vouched_by` and `vouches` only when it was [added beside other root keys](/reference/ceremony-record/#an-added-root-key). It has `x509_spki_sha256`, `openpgp_fingerprint` and `removal_sha256`. Its `attestation/` folder holds `slot-XX.pem` for the slots of its X.509 and OpenPGP keys, `card.pem` and `result.json`. It holds the slot of the recovery key exactly when `recovery.pub.pem` is there. `recovery-pair.json` is there exactly when `recovery.pub.pem` is, and holds the same P-384 key and the ML-KEM-1024 key of the [paper](/reference/recovery-paper/). The ML-KEM half is not attested, and `result.json` says so. The birth of a company's root writes it.

A company's root in AWS KMS has `store` `aws-kms`, one label, and in `store_ref` the ARN of each of its keys. It has no `ssh_arn` and neither `vouched_by` nor `vouches`. Its `attestation/` folder holds [the evidence files](/reference/kms-root/#evidence-files) of each key and `result.json`.

A key of a certificate root has `certificate_only`, no fingerprint and no file of an OpenPGP slot in `attestation/`. A company's key on a card with neither the fingerprint nor `certificate_only` is refused, and so is one with both.

:::note[Proposed]
Revocation material that is made again later (record 0007, rule 23) cannot change this file. Where its digest is kept besides the ceremony record of the ceremony that made it is open ([issue #8](https://github.com/truvity/ritueel/issues/8)).
:::

## The root certificate

Every X.509 root key's certificate has this profile. A relying party can check every row. Before the certificate is written, code that did not make it checks it against this profile.

| Field | Value |
|---|---|
| Version, serial | 3. A positive number of at most 20 bytes from a cryptographic random source, with at least 64 random bits. |
| Signature | `ecdsa-with-SHA384`, self-signed with the root key's own P-384 key. |
| Issuer, subject | The same name: one common name, `<name> Root <label>`, from `ritueel.yaml`, for example `CN=Example Root A`. A test root key's name ends in ` (TEST ONLY)`: `CN=Example Root A (TEST ONLY)`. |
| Subject public key | The root key's X.509 key: ECDSA on P-384. |
| Validity | `notBefore` is the ceremony time; `notAfter` is 36 calendar months later (same day and time of the month, or the last day of the month if it has none), both UTC. |
| Basic constraints | Critical. `cA` true, no path length. |
| Subject key identifier | Not critical. The leftmost 160 bits of the SHA-256 of the subject public key bits (RFC 7093, section 2, method 1), as in the [intermediate's profile](/reference/hand-off-contract/#what-is-issued). |
| Key usage | Critical. `keyCertSign` and `cRLSign`. |
| Name constraints | Absent: constraints belong to the intermediates. |
| Anything else | Absent, the authority key identifier included (RFC 5280, section 4.2.1.1, allows it in a self-signed certificate). |

The extensions stand in the certificate in the order of the table: basic constraints, subject key identifier, key usage. The order changes the bytes of the certificate, and it is the order of the test vectors. The package `internal/pki` builds this profile; the tests check it with OpenSSL and against the test roots.

**Each use re-issues it.** Every ceremony that signs with a root key makes a new certificate over the same key and the same subject, with a new serial, starting at the ceremony time ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 15). The new certificate is a new file in the trust set ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), rules 12 and 31); the earlier trust set keeps the earlier one. A root key that is used every year or two therefore never comes close to its end, and pins on its key never change.

## The OpenPGP primary

Every root key's OpenPGP primary has this profile, as [record 0009](../decisions/0009-release-keys-and-the-keyring.md), rules 1, 2 and 4, decide.

| Part | Value |
|---|---|
| Key | Version 4, ECDSA on P-384 (algorithm 19). The creation time is `openpgp_created`. |
| User ID | One: `<name> Release Root <label> <release_address>`, for example `Example Release Root A <release@example.com>`. A test root key's adds ` (TEST ONLY)` before the address. No person's name. |
| Self-signature | A positive certification (type `0x13`) of the user ID, SHA-384. Hashed: signature creation time (the ceremony time), key flags `0x01` (certify only), key expiration time, marked critical, so that the key expires 36 calendar months after the ceremony, and the issuer fingerprint. Unhashed: the issuer key ID ([the packet rule](/reference/hand-off-contract/#issuer-key-id)). |
| Subkeys | None of its own. It binds the subkeys that a requester asks for through the hand-off. |
| Revocation | A key revocation signature (type `0x20`), made when the key is born and stored apart from it. |

**Each use extends it,** with a new self-signature of the same shape at the ceremony time. The new certification is added to the primary's certificate in the keyring file of the new trust set, which is planned to start from the certificate of the newest one.

The package `internal/openpgp` builds this profile; the tests check it with gpgv and sqv. The same package reads a subkey request, with its back-signatures, for the checks of the [hand-off contract](/reference/hand-off-contract/#openpgp-subkey), so that the check and the binding use one reader.

The test roots of the [hand-off vectors](/reference/hand-off-contract/#test-vectors) follow both profiles, with the name `Example Test`.

## The software root's key files

A software root key ([the `software` store](../decisions/0002-where-a-key-lives.md)) serves tests, drills and development, and never anchors a signed release ([record 0002](../decisions/0002-where-a-key-lives.md), rules 7 and 8; [record 0009](../decisions/0009-release-keys-and-the-keyring.md)). Its private key is in a file in a **key directory**, given by `--key-dir DIR`, which ritueel refuses when it is the bundle or inside it, or inside the work tree of a repository that holds the bundle ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md), roads not taken: key files inside the bundle). The key directory of a test root cannot be on a FAT or exFAT volume: its key store needs hard links, file modes and owners. A key file of more than 64 KiB is refused before it is parsed. Every command that writes a key file, and every ceremony record of a ceremony that uses one, says that a software root key can be copied (record 0005, rule 27).

| File | Content |
|---|---|
| `<label>.x509.key.age` | The X.509 root key: a PKCS#8 `PrivateKeyInfo` (RFC 5958), PEM-armoured as `PRIVATE KEY`, encrypted with age to the recipients below. |
| `<label>.openpgp.key.age` | The primary, in one of two forms, and a reader refuses the other. For a key that ritueel made: a transferable secret key, binary (RFC 9580, section 10.2), version 4, whose secret key material is not protected inside (S2K usage 0) because age encrypts the whole file. For an adopted key: one version 4 secret-key packet, not protected inside, with no user ID and no signature; its public part is byte for byte the first packet of the certificate that the bundle keeps, which holds the key's history. |
| `<label>.revocation.<reason>.pgp.age` | The primary's revocation signature for one reason, `compromised` or `superseded` (or one the holder added), encrypted the same way. One file for each reason; the SHA-256 of the signature packet before encryption is the reason's entry in `revocations`. |
| `<label>.removal.jws.age` | The key's removal authorisation, encrypted the same way; the SHA-256 of the JWS text before encryption is `removal_sha256`. |

- **Encryption.** The age format (`age-encryption.org/v1`). By default a key file is encrypted to two recipients: the public half of an age key (the unlock key) and a recovery recipient. A passkey on each card named as a way to open the file (the root cards) unwraps the private half of the unlock key; any one of those cards is enough, and a file may name more than two; the recovery key is an age identity in a passphrase-protected file kept apart from the cards ([record 0002](../decisions/0002-where-a-key-lives.md), rules 19 to 21). Encrypting needs no card. The members that hold the wrapped private half of the unlock key, and the recovery file, are fixed with the passkey proof (M1), and are not written here before it.
- **A passphrase instead,** for a holder without cards: the age passphrase recipient, which derives the key with scrypt (record 0002, rule 22). A passphrase file holds only that recipient, because the age v1 specification says "An scrypt stanza, if present, MUST be the only stanza in the header" (read 2026-11-11, [age v1](https://age-encryption.org/v1)). The passphrase is read from the terminal without echo, or from `--passphrase-fd N`; it is never a flag, an environment variable or a line of output. A script root that is not a test root uses it ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md), rule 27).
- **A test root** is marked at birth and has no passphrase ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md), rule 26). Its X.509 keys are made through the key port of [atoom](https://github.com/truvity/atoom), with no encryption, in the folder `test-only-keys` of the key directory (mode `0700`), one file for each key, named by its purpose: `x509-root-a.p8` for key A (PKCS#8, binary, mode `0600`). The folder's name marks them as test keys, and the files carry no marker line. Its other files are written with no encryption, beside that folder: `<label>.openpgp.key.asc` and `<label>.revocation.<reason>.asc`, ASCII-armoured with the header `Comment: TEST ONLY`, and `<label>.removal.jws`. The names of its keys carry ` (TEST ONLY)` too, and `apply` refuses to put a test root and a real root in one trust set.
- The holder keeps the revocation files and the removal authorisation apart from the key files, as for a card ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 23).

## Follow-ups

- The code that writes the wanted files after the starter files (`want`), the card maps, the sealed files, the `attestation/` files and the `aws_kms` block ([issue #8](https://github.com/truvity/ritueel/issues/8), [issue #11](https://github.com/truvity/ritueel/issues/11), [issue #12](https://github.com/truvity/ritueel/issues/12)); their formats are on [the cards page](/reference/cards/) and [the cloud root page](/reference/kms-root/).
- The ceremony folders of the other ceremonies (a request, a card, a cloud key, a change of the root keys) and the commands that write them ([issue #9](https://github.com/truvity/ritueel/issues/9)).
- The CRL of a company's root on two root cards is written from its first [intermediate](/reference/ceremony-record/#an-intermediate) on. Its entries for the cross-certificates of a revoked root key are built. Its entries for a revoked intermediate and the SSH CA key list come with their builders ([issue #30](https://github.com/truvity/ritueel/issues/30), [issue #55](https://github.com/truvity/ritueel/issues/55)), in M4. The first form of the keyring file, with the primaries only, is written from M2; its full form, with the subkeys and their bindings, comes with its builder ([issue #15](https://github.com/truvity/ritueel/issues/15)) in M5.

## Later

These are named and are not rules. Nothing on this page depends on them.

- A store of every old text of a wanted file ([record 0006](../decisions/0006-bundle-history-and-trust-files.md), roads not taken). Until then the copies in each ceremony folder, and git, keep the old texts.
- A change over several files, written as one step.
- A decided repair of a fork ([issue #138](https://github.com/truvity/ritueel/issues/138)).
- The sealed single-file form of the history, for backups that reveal nothing ([the roadmap](/roadmap/#after-the-first-version)).
- Trust numbers that skip for another reason than a stopped and closed ceremony. Until then the number grows by one (record 0006, rule 14).
- Root state as files: a key's state is read from the ceremony records, as in [`root.json`](/reference/bundle/#rootjson).

## Standards

| Standard | Used for |
|---|---|
| [RFC 5280](https://datatracker.ietf.org/doc/html/rfc5280) | The root certificate profile. |
| [RFC 7093](https://datatracker.ietf.org/doc/html/rfc7093) | The subject key identifier. |
| [RFC 9580](https://datatracker.ietf.org/doc/html/rfc9580) | The primary, its self-signature and revocation, transferable secret keys. |
| [RFC 5958](https://datatracker.ietf.org/doc/html/rfc5958), [RFC 7468](https://datatracker.ietf.org/doc/html/rfc7468) | PKCS#8 private keys and their PEM armour. |
| [age v1](https://github.com/C2SP/C2SP/blob/main/age.md) | Encryption of the software root's key files, and the passphrase recipient (scrypt). |
| [JSON Schema 2020-12](https://json-schema.org/draft/2020-12) | The schema of `ritueel.yaml` and of a delegation file. |
