# Changelog

This file is written by hand, for the person who uses a release. It is not a list of commits; the history is in git.

## How it is kept

- A pull request that changes what a user notices adds a bullet under `## Unreleased`: a new command, a changed output, a new file format, a fix for a visible fault.
- The maintainer renames `## Unreleased` to the version and the date at release time, and starts a new `## Unreleased`.
- A breaking bullet starts with **Breaking:** and says what to do first.
- Pure refactors, tests, documentation and dependency bumps need no bullet.
- The file names no ticket of a private tracker, no real account and no person other than the maintainer.
- Versions are never reused. A mistake is fixed by the next version ([GOVERNANCE.md](GOVERNANCE.md)).

## Unreleased

- `ritueel app` has the Publish page of a public GPG key, on its own and as a step of the goals that change the key (make, add a card, lost card, renew). It shows what each key server has, asks for your yes on its question page, sends, reads it back, and saves the public key file. A test key is never sent, so with today's test keys nothing leaves. It is tested against a local test server only.
- The app and the terminal can do the yearly renewal (`ritueel keys renew`), for a GPG key and for a certificate root. It says the new last day before the yes. Test keys on test cards only, tested on simulated cards.
- The app and the terminal can add one more day-to-day card (`ritueel keys add`), and can end the keys of a lost day-to-day card and make a new one (`ritueel cards lost`). The keys of a lost card are revoked as compromised, after a page that says it cannot be taken back. Test keys on test cards only, tested on simulated cards.
- `ritueel cards lost`, and the app, also take a lost or stolen root card. For a GPG key its keys are ended as compromised, the other root card takes over, and a new root card gets a new standby; when the published key was lost, the day-to-day cards are new ones. For a certificate root the lost key is taken off the root list and the new files are saved for your machines; ritueel cannot make a new root key in its place yet. ritueel publishes nothing. Test keys on test cards only, tested on simulated cards.
- New command `ritueel files calendar`. It saves one calendar file of the dates to act on for all your owners: the days from which keys are renewed and the days on which they end. The file names no person, card or address. `ritueel app` offers the same file after it made or renewed keys, and saves it into your folder Documents. The ends of CRLs and of intermediates are not in it yet.
- A wrong PIN of a root card no longer needs a tool of another maker while two tries are left. `ritueel cards check-pin CARD` asks for the PIN at a terminal and has the card check it once; a right one gives the card all its tries again. The app asks for it by itself before a ceremony. With one try or none, ritueel sends no PIN.
- A root card whose PIN is locked is no longer lost. `ritueel cards unlock CARD` gives it a new PIN with the PUK that its set-up sealed in your folder. It asks for the passphrase of that sealed file, the new PIN twice and the name of the card. The keys on the card stay, and nothing is signed. Tested on simulated cards only. If the PUK is blocked too, or the sealed file is gone, the card counts as lost.
- **Breaking:** `ritueel` without a command now ends with exit code 0. Before, it was a usage error with exit code 2. If a script counts on that code, give it a command first.
- `new --template software` and `apply` make a GPG key for the releases of a project or a company: two main keys on two root cards, the published key and its standby, with the release address and no person in the user ID, and no earlier key. The trust set holds `keyring.gpg` with both public keys, which `gpg`, `gpgv` and `sqv` read. A signing subkey for releases is made on a day-to-day card and bound below the published key, `ritueel revoke --card` ends it, and the yearly renewal renews its binding; `keyring.gpg` holds it. A signing key that is not on a card is not built yet, and neither is extending, replacing or revoking a main key, so the yearly renewal stops about two years after the birth. The plan and the ceremony record are version 2, so version 0.2.0 refuses such a bundle. Tried with simulated cards only, and not with `apt` or `rpm`.
- `ritueel app` opens ritueel in a window of its own, with the installed Chrome or Chromium on Linux. It leads you to your own GPG key on cards, from an exported GPG key or with none yet, or to a certificate root on two new cards or on the two cards of that key. It makes test keys on test cards only, **not yet with real root cards**. Tested on simulated cards only.
- `ritueel keys make root` leads you through the same certificate root in the terminal, one question at a time, and ends with the `apply` commands that do the same. It makes test keys on two test cards only, new ones or those of your GPG key, and no backup recovery keys. `ritueel` without a command names this command for a root that is not finished. Tested on simulated cards only.
- `ritueel keys sign intermediate`, and `ritueel app`, lead you through the signature of an intermediate for sluis, OpenBao or cert-manager, with a certificate root on two cards. For a request with no proof you say the limits and compare the fingerprint first. A renewal is not built. It signs with test keys on test cards only. Tested on simulated cards only.
- `ritueel keys make gpg` leads you through the same goal in the terminal, one question at a time, and ends with the `apply` commands that do the same. It makes test keys on test cards only, with the main key on two cards. Tested on simulated cards only.
- `ritueel` without a command shows what is left to do for your keys, what ends first and the command that goes on. `ritueel keys`, `ritueel cards` and `ritueel files` show your keys by owner, your cards and your folders. All four open no key, need no card and change nothing. They read [a list of owners](docs/reference/owners.md) in your home folder. Only `ritueel app`, `ritueel keys make gpg` and `ritueel keys make root` write that list, so for keys that you made on the command line they show the folder of `--dir`, the bundle in which you are, or, when there is no list, what is in `~/.local/share/ritueel`.
- New command `ritueel sign release`. It signs one file with a signing key in AWS KMS and writes a detached OpenPGP signature, in a workflow with no person there. It reads your public key file first and refuses a key that may not sign. It was tested only against a made-up service, and never run against AWS.
- `check request` judges a request whose key is in AWS KMS. It reads the key with your own AWS credentials, or with the read role that the delegation names, and loads them only for such a request. Before, it stopped at check 7. It was never run against the real service.
- ritueel keeps its own files in `$XDG_CONFIG_HOME/ritueel` when that variable holds a whole path, and else in `~/.config/ritueel`. A list that stands in `~/.config/ritueel` already is still found.
- New command `ritueel keys publish`, for a person's own OpenPGP key. It shows what each key server has, sends your public key after one typed `yes`, and reads it back. It also saves the public key as text, compares the public list of a GitHub name, looks for older copies at servers you name (`--older`) or at those of your list (`--find-older`), sorts the day-to-day keys it finds, shows what your answers about them would mean (ending or adding such a key is not built yet), and keeps your own list of servers. It opens no card and no key file. It is tested against a local test server only: no real server was asked yet. `apply` now names this command in its next steps about publishing.
- Commands that write to a card also work on a system whose kernel is built without `madvise`, such as AirgapOS. Before, they refused to run there.
- The set-up of a card now advises a passphrase of its own for its sealed file, one that opens nothing else. Before, it suggested the passphrase of your key file or of your backup.
- The birth of your main keys, and of a new standby, proves the management key of each new card before it opens an attempt. A touch that is missed there ends the run with no card changed and nothing to close. When a root card is missing, a wrong card is there or a third one is connected, the run says so and waits, as the birth of a company's root does. Before, it ended.
- `check history`, `status` and the other commands also read version 2 of the ceremony record. It is for a yes that is given in a window of ritueel, and for a ceremony that version 0.2.0 does not know: each is named below. Every other ceremony on the command line writes version 1, as before. Version 0.2.0 refuses a history that holds a version 2 record.
- `revoke` takes a company's root key off its root list after one root card is lost, stolen or broken: `ritueel revoke KEY --reason compromised --material FILE --removal FILE`. It needs the two files that the birth stored for that key, and the other root card with its PIN and one touch. The lost card is not needed. A host that took a list from a thief takes the new list. `status` then warns that one root key is left (`root-set`). Tested on simulated cards only. A second root key cannot be added yet, and with both cards lost no command can help: `revoke` then writes nothing and says what to do by hand.
- `apply` signs an intermediate for a service under a company's root on two root cards. It needs a wanted delegation of the type `x509-intermediate`, a request with a proof in `requests/`, one root card and five touches (four for a certificate root). The key that signs renews itself in the same ceremony and signs its first list of revoked certificates (CRL). A service whose own key is in a cloud store, and the renewal and the revocation of an intermediate are not built. Proven with test keys only.
- `apply` also signs an intermediate from a plain request: a PKCS#10 request with no proof beside it. The wanted file of the delegation must allow it with `plain_request: true` and `certificates_for: servers`, `clients` or `both`. The names in that file are the limits of the certificate, never those of the request. The certificate is valid for 13 months and can sign for no other authority. ritueel cannot check where this key lives, so the plan shows the key in two forms, and you compare one of them with the service before you say yes. A proof that is there is always judged: a broken one is refused, never read as a plain request. The answer is the certificate alone. Tested with requests that OpenBao and cert-manager made, on simulated cards only. No answer was installed in one of them yet.
- `apply` takes a person's whole target at once: two new main keys, several day-to-day cards and the encryption key. Write all wanted files at the start and run `apply` until it says `nothing to apply`. What is for a main key that is not born yet waits for its birth, and `apply` says so. Keys on several cards are made card by card, by name; before, `apply` refused them with `two-cards`.
- A company's root on two root cards can be a certificate root only, without a GPG key for releases. Write `certificate_only: true` in `ritueel.yaml`, with no `release_address` and no `want/roots/openpgp.yaml`, before the birth. The birth takes fewer touches, the yearly renewal takes two, and there is no `keyring.gpg`. The plan, the ceremony record and the `root.json` of such a root are version 2, so versions 0.1.0 and 0.2.0 refuse its bundle. `revoke` of one of its keys takes `--removal` and no `--material`. A root with both keys is made and written as before, and a bundle that lost its GPG half is refused as before. It was tried with simulated cards only.
- A certificate root needs no personal GPG key: its bundle can prepare its own two root cards. Write the card files with no `other_rows`, and `apply` adopts each card (row 2) and then makes the keys. `ritueel new --certificate-only` writes the starter files of such a bundle. Such a bundle does not yet give its card secrets to another bundle. Tried with simulated cards only.
- A company's root can be made in AWS KMS. Write `store: aws-kms` for its one key in `ritueel.yaml`, with the block `aws_kms`, and run `apply --revocation-dir DIR --admin-profile NAME`. `apply` renews it each year, and shows a key policy that changed since the last ceremony before you confirm. It also signs an intermediate, from both kinds of request and with the CRL of the root, as a root card does. `check history`, `status` and `close` know it. **It was never run against the real AWS KMS**, only against a made-up service, so try it in a test account first. ritueel cannot adopt a key that exists. The plan, the ceremony record and the `root.json` of such a root are version 2, so versions 0.1.0 and 0.2.0 refuse its bundle.
- With a company's root in AWS KMS, `apply` tries the ceremony record before the first signature. When the record could not be written at the end, for example because a folder of the bundle takes no file, it stops and nothing is signed.
- `sign release` and `check request` refuse a setting that sends the calls for AWS to another address, such as `AWS_ENDPOINT_URL` (`kms-address`).
- One command at a time works in a bundle. While `apply`, `close`, `revoke` or `check restore` runs, a second one of them on the same computer is refused (`bundle-in-use`, exit code 3) and changes nothing. A command that was killed blocks nothing. Commands that only read are never refused by it. Two computers on one shared drive do not see each other.
- The name of a person in `ritueel.yaml`, and each name in `want/openpgp.yaml`, may hold Latin, Greek or Cyrillic letters such as é or ж. Before, only plain Latin letters were taken. A name uses one script. A Greek or Cyrillic name made only of letters that look Latin is refused. Files with a plain name are read as before.
- A person who has no GPG key can make the first one on two root cards: `ritueel new --template personal --no-earlier-key DIR`, then `apply`. There is no key file and no `--key-dir`. The root file says `replaces: none`. The plan, the record and the `root.json` of the first key have version 2. This is tested on simulated cards only. Version 0.2.0 refuses such a bundle.
- Questions and messages of a ceremony are clearer. Only words changed:
  - The question before the first signature of a company's birth shows each fingerprint and each SHA-256 on a line of its own, in plain text. Before, the spaces were printed as `\x20`.
  - That question now says to type `yes` in small letters, that there is one try, and that the keys are not used after any other answer.
  - The question for the PIN of a day-to-day card names the card and its serial number, and says that it is not the PIN of the root card when one is in the same run.
  - A new passphrase of a key file: the question says that it is for this file only, and to write it on paper first.
  - `check restore` says that the check is not complete when a step did not run and nothing failed. Before, it said that the copy did not pass.
  - A wrong card at the port: the message names the card to put in.
  - `apply` names each day-to-day card that gets no key because its file has no `touch` line.
  - The next step after a ceremony is first to copy the bundle to another disk or stick, and to commit it later. An offline computer may have no git.

## 0.2.0 - 2026-12-28

The second version, again an unsigned pre-release that nobody outside the project has reviewed. New: the yearly renewal of a person's published key and of a company's root, warnings before they end, and a recovery pair for backups made on its own. Commands, output and flags may still change.

The renewals passed a [rehearsal on real cards](https://github.com/opwerm/ritueel/blob/main/docs/research/rehearsal-of-the-renewals-on-real-cards-2026-12-28.md) with test keys, on one card model and firmware. No real ceremony has been held.

### What is new

- **Renewal of your published key on a root card.** `apply` renews your daily subkeys, your encryption key and the certification of your standby, and the key itself when a new end would pass its own. It is due from 4 months before an end. It takes the root card, its PIN and one touch for each signature, and no day-to-day card. A due renewal goes before a new subkey or encryption key. While every end is more than a month away, setting up or loading a card goes first. An ended encryption key is renewed, no longer refused. A subkey that was made elsewhere is left out (`request-needed`). `close` settles a stopped run, and `check history` judges the renewal. Proven on real cards with test keys.
- **Renewal of a company's root.** `apply` renews the root certificate, the OpenPGP primary and the root list, over the same keys. It is due from 4 months before the first of those ends. It takes one root card (the card of the year, or another with `--with CARD --reason TEXT`), its PIN and three touches, and writes the next trust set for you to publish. `close` settles a stopped run, and `check history` judges the renewal. Proven on real cards with test keys, with the card of the year; `--with` was tried with simulated cards only.
- **Warnings for your published key.** From 4 months before an end, `status` says that a renewal is due, what ends first and on which day. It warns about each subkey and the certification of your standby at 60 days (notice, exit code 10), 30 days (alert, 11) and 14 days or past (critical, 12). For a standby key that ends soon, it says who can extend it. `--output json` findings have a new member `object`.
- **`status` for a company.** It now works on a company's bundle: it shows the root keys, the root list and the card of the year, and warns before the list and the certificates and primaries end. Proven on real cards with test keys.
- **Extending the standby key.** `apply --with CARD`, with the card of your standby, extends that key on its own card, to 36 months after the ceremony. Bring the card home once, about two years after the keys were made; `status` says so from 12 months before the standby ends. Proven on real cards with test keys.
- **A new subkey extends your published key.** A new subkey or encryption key that would outlive the key now extends it first, in the same ceremony, to 36 months after it. That takes one more touch for each signature of the key itself. Before, `apply` made the plan and refused to run it. This covers a day card that is replaced late, the former standby after a takeover, and a published key that has already ended. Proven on a real card with test keys for a new encryption key; the other cases were tried with simulated cards only.
- **A recovery pair on its own.** `new recovery-pair --out DIR` makes a backup recovery pair in software with no bundle: a closed file under a passphrase of yours, and a public file. `check recovery-pair FILE --public PUBLIC` checks that the file opens and is the pair of the public file. Both show the label of the pair. See the guide [Make a recovery pair for backups](https://github.com/opwerm/ritueel/blob/main/docs/guides/make-a-recovery-pair.md).
- **A company's birth can take that pair over.** Name its label in `software_recovery_pair` of `ritueel.yaml` and give the closed file with `apply --recovery-software FILE`. The birth then makes no third pair and writes no closed file. An older version refuses a `ritueel.yaml` with the member. Proven on real cards with test keys.

### Fixed

- The last words of the birth of a company's root said to delete the folder of `--revocation-dir` after it was copied. Keep it: it is the first of the two copies of the revocation files and removal authorisations. Version 0.1.0 prints the wrong words.

### What it does not do yet

- **Renewal is partial.** An adopted key, its subkeys and subkeys that ritueel did not make are not renewed. Nothing is renewed by itself: a person runs `apply`, and `status` warns only when you run it. It gives no warning before a subkey of an adopted key ends. Write the dates down.
- **No intermediates.** A company's root certifies nothing yet.
- **A cut during a write can break a bundle on a USB stick.** Keep a copy of the bundle.
- A company's root key cannot be revoked or replaced.
- No SSH certificate keys, no CRLs, no roots in a cloud key service.
- No change of your user IDs, no retiring of a primary key, no publishing to keyservers.
- No `want`, `join`, `publish` or `wizard` command: you edit the wanted files yourself.
- `check restore` does not check signed commits, and does not check a company's copies.

## 0.1.0 - 2026-12-28

The first version. It is an unsigned pre-release, it is early, and nobody outside the project has reviewed it. ritueel runs key ceremonies on your own computer: it shows a plan, you confirm it, and it writes a record of what it did into a folder that you keep, the bundle. Commands, output and flags may still change.

### What it does

- One static program for Linux, amd64 and arm64. A command that opens a key keeps its secrets out of swap and core dumps, or refuses to run.
- `ritueel new` makes a bundle for your own OpenPGP key or for a test root. `ritueel apply --plan-only` shows what would be done, and `apply` does it after you confirm.
- Makes an X.509 test root with keys in files. For tests only.
- Takes over your own OpenPGP primary key (RSA-4096, Ed25519 or P-384) with a new end date, keeps it in an encrypted file and makes its revocation files.
- Adds a signing or authentication subkey under it, made elsewhere or on a YubiKey (firmware 5.7.4 or newer). Gives the card a random Admin PIN, sealed in the bundle.
- Makes an encryption subkey in software, keeps a backup of it in the bundle and loads it onto your cards.
- Makes two main keys on two root cards, one published and one on standby, with new daily keys under the published one. `ritueel revoke` ends a lost key, and the standby takes over; `revoke --card` revokes the subkeys of a lost day card.
- Makes the root of a company on two root cards: two root keys, one root list, revocation files and, if you ask, recovery keys on paper and in a file.
- `check history` checks the records of a bundle, `check restore` checks a copy of your key directory, `status` shows what is due for your own key, and `close` settles many, not all, stopped runs.
- `check request` judges a signing request against your policy and signs nothing. `verify root-list` checks a signed root list on a host.
- The files this version writes stay readable by every later version ([which files](https://github.com/opwerm/ritueel/blob/main/GOVERNANCE.md#formats-fixed-by-the-first-version)).
- Tried: the card ceremonies passed rehearsals with test keys on one card model and firmware; no real ceremony has been held. Another implementation agrees with all 303 test vectors for X.509 requests, answers and root lists. OpenPGP requests have only been written and read by ritueel itself.

### What it does not do yet

- **Nothing is renewed.** Signing and encryption keys and the certification between main keys end after about 13 months, and a company's root list expires then. `status` gives no warning before they end. Write the dates down.
- **No intermediates.** A company's root certifies nothing yet.
- **A cut during a write can break a bundle on a USB stick.** Keep a copy of the bundle.
- A company's root key cannot be revoked or replaced, and `status` does not work on a company's bundle.
- No SSH certificate keys, no CRLs, no roots in a cloud key service.
- No change of your user IDs, no retiring of a primary key, no publishing to keyservers.
- No `want`, `join`, `publish` or `wizard` command: you edit the wanted files yourself.
- `check restore` does not check signed commits, and does not check a company's copies.
