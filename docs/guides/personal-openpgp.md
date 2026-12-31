---
title: Your own OpenPGP key
description: Make your own OpenPGP primary offline and a daily signing subkey on a card, bind one to the other, and keep both alive, with a drill on a rehearsal card first.
sidebar:
  order: 9
---

*Partly built: `ritueel new --template personal`, the adoption of a key you already have ([If you already have a primary](#if-you-already-have-a-primary)), the adding of a subkey to that key, made elsewhere or on a card ([Day-to-day subkeys](#day-to-day-subkeys)), and [the encryption key](#encrypted-mail) are built. The make and the load of the encryption key have run on one spare card with a test key ([the measurements](../research/encryption-key-on-a-card-2026-12-25.md)). The steps under Steps, which make a new primary and a subkey on a card, are the plan that `ritueel apply` will follow ([issue #18](https://github.com/truvity/ritueel/issues/18), M3 for stage one); the record behind it, [record 0008](../decisions/0008-a-persons-own-key.md), is `Accepted`: a signing subkey and an authentication subkey on each day-to-day card, an encryption subkey made in software, and a software primary replaced at most every three years. The steps below make the signing subkey; the other subkeys are in [Day-to-day subkeys](#day-to-day-subkeys). The files are in [Personal OpenPGP](/reference/personal-openpgp/). Read [the OpenPGP custody chain](/learn/chain-openpgp/) first for why a primary key and a daily subkey are two keys.*

**Know this before you start.** ritueel is early: an unsigned pre-release that nobody outside the project has reviewed.

- A signing or authentication subkey and an encryption key end after about 13 months. Under a published key on a root card, `ritueel apply` [renews them](../reference/ceremony-record.md#a-renewal) when they are due; under an adopted key the renewal is not built. Under a published key on a root card `ritueel status` says from 4 months before the end that a renewal is due, and warns at 60, 30 and 14 days; under an adopted key it gives no warning before a subkey ends. It only speaks when you run it, so write the date down.
- If a write is cut, for example when a USB stick is pulled or the power fails, the bundle can be left broken. This is not yet proven on a real stick ([the bundle](../reference/bundle.md)). Keep a copy of the bundle and make it again after each step.

You want to sign commits and releases, and maybe log in, with a key that cannot be copied off your computer, and a primary key you can lose a card without losing. The answer is two keys: a **primary key** that signs rarely and stays offline in an encrypted file, and a **daily subkey** that is born on a card and does the signing.

## What you start with

- A card for daily use, with an OpenPGP applet and firmware 5.7 or later. Not a root card: a root card holds only the keys of roots ([Prepare a root card](/guides/prepare-a-root-card/)).
- A place offline for the key directory, such as an encrypted drive, and a second one for a copy.
- Two places apart from both for the revocation files.
- Your password manager, with an entry for the card's PIN and, if you have no root cards, one for the key file's passphrase.

## Steps

**These six steps are a plan. Do not follow them: they are not built.** `ritueel want`, `apply --backend file` and a new primary key made in a file do not exist. What you can do today is [adopt a key that you already have](#if-you-already-have-a-primary), and the sections after it. With no key yet, you can [make your first two main keys on root cards](main-keys-on-cards.md#with-no-key-before).

1. **Make the bundle.** Run `ritueel new --template personal DIR`; it writes `kind: personal` and the root and user ID files. Then run `ritueel want`: set your name and address, and write one delegation called `daily` ([the file](/reference/personal-openpgp/#the-bundle)). Result: a bundle under version control.
2. **Make the primary key.** `ritueel apply --backend file --key-dir DIR` (`--key-dir` is proposed), the first `apply` of the bundle. The key file is opened as [record 0002](../decisions/0002-where-a-key-lives.md) says; a passkey on each root card is the default way (decided, not yet proven on a card: milestone M1); with no root cards, ritueel asks for a passphrase, once for each key, without echo. Result: the primary key in an encrypted file, two encrypted revocation signatures beside it in the key directory (one for *compromised*, one for *superseded*), and a first public certificate. It tells you plainly that the primary key can be copied. A key file is opened only in the offline system, except for a test root ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md), rule 22).
3. **Store the revocation files** apart from the key directory and from each other, as in [Revoke a key](/guides/revoke-a-key/). Result: you can revoke the primary key even if the key directory is lost.
4. **Make the daily subkey on the card.** Write the wanted card file of your daily card with `ritueel want`, name that card in the `card` member of the delegation `daily`, then run `ritueel apply`. Read the plan, type the first eight characters of its digest, type the card's PIN at the terminal, and open the key file as in step 2. Result: a subkey born on the card, bound by the primary key for about 13 months, with the card's attestation recorded.
5. **Use the certificate.** `gpg --import` the certificate file of the newest trust set, then follow [Sign git commits and tags](/guides/openpgp-sign-git/) or [An authentication subkey for SSH](/guides/openpgp-ssh-authentication/). Result: `gpg` signs with the card.
6. **Back up.** After an adoption `apply` prints the next steps: make two copies of the key directory, check each with `ritueel check restore`, keep the original key until a copy has passed, copy the bundle to another disk or stick and commit it, and run `ritueel status` ([the steps and the command line](/guides/after-a-ceremony/#what-ritueel-prints)). Result: you know each copy opens.

## If you already have a primary

You can bring a key you already have under ritueel. ritueel keeps the primary key in an encrypted key file, signs your user IDs again with a new end date, makes the revocation signatures and a new public certificate, and records the ceremony ([record 0008](../decisions/0008-a-persons-own-key.md), rule 5). It publishes nothing, and it never changes your own OpenPGP program or its copy of the key. A subkey on a card comes later, as [a step of its own](#make-a-key-on-your-day-to-day-card). The yearly renewal and publishing are not built.

The key must be a version 4 primary, RSA-4096, Ed25519 or P-384, with its secret in your own OpenPGP program (not on a card).

Run the plan on the offline system: ritueel cannot check which machine it is, and keeping that rule is yours. The places of [What you start with](#what-you-start-with) are the ones used below.

The computer that runs `apply` and `check restore` must keep the program's memory out of swap. ritueel checks this before it opens a key or asks for a secret, and refuses when it cannot. On a computer with swap, ritueel does this by itself where your system has systemd and a session of your own. Where it cannot, it says what to do ([what is checked](/reference/cli/#protection-of-secrets)).

1. **Make the bundle.** Run `ritueel new --template personal DIR`. In your editor, set your name and address in `ritueel.yaml`: they become the primary user ID. In `want/roots/openpgp.yaml` write the fingerprint of your key and `valid_until`, a day at most 36 months ahead ([the file](/reference/personal-openpgp/#the-bundle)). In `want/openpgp.yaml` list further user IDs, and give `retire: true` to one that you want to retire. Result: the wanted files say which key, until when, and which user IDs.
2. **Export the key.** In your own OpenPGP program export the secret key of the primary to a file outside the bundle and outside any repository, named with letters, digits, dots, hyphens and underscores, for example `export.asc` (with GnuPG: `gpg --export-secret-keys --armor <fingerprint>`). Result: a file with the secret. Keep its passphrase if you protected it. Your key stays in your program.
3. **Make the plan.** Run `ritueel --dir DIR apply --plan-only --import export.asc`. It opens no secret and asks for no passphrase. Result: the plan in words and its digest, and a plan folder under `history/`. If it is refused (exit code 3), the text and the reason say why ([the reasons](/reference/personal-openpgp/#the-plan-of-an-adoption)): change the wanted file, or fix the key in your own program and export it again.
4. **Read the words.** Check that the fingerprint is yours, the new end of the key, what happens to each user ID (kept, new or retired), the signatures to be made, and what is left out. Certifications that other people made on your user IDs are left out of the new certificate; they stay in your own keyring and on the key servers. Result: you know what you are confirming. The plan is good for 24 hours; after that, make it again.
5. **Run the plan.** Make an empty folder `KEYS` for the key directory on your offline place, outside the bundle. Run `ritueel --dir DIR apply history/<ceremony>/plan.json --import export.asc --key-dir KEYS`. Type the first eight characters of the digest, then the passphrase of the export if it is protected, then a new passphrase for the key file, of at least 15 characters, twice. A script gives the passphrases with `--passphrase-fd N` ([the flag](/reference/cli/#flags-every-ceremony-shares)). Result: the key file `A.openpgp.key.age` and one encrypted revocation file for each reason, `A.revocation.compromised.pgp.age` and `A.revocation.superseded.pgp.age`, in `KEYS`; in the bundle `roots/A/root.json`, the trust set `trust/1-<8 characters>/` with `<fingerprint>.pgp` and `<fingerprint>.asc`, and the ceremony record. The key file and the revocation files open with the same new passphrase: keep it in your password manager.
6. **Keep the files.** Copy the key directory, which holds the key file and the revocation files, to the second place, apart from your cards ([where revocation files are kept](/reference/revocation-material/#where-it-is-written)). The restore check needs the revocation files in the copy. Result: the key and each revocation file are in two places. Commit the bundle.
7. **Check the copy.** Run the line that `apply` printed: `ritueel check restore --key-dir COPY --expect-last DIGEST --accept-not-run 3 --dir DIR`. `COPY` is the key directory in the second place, and `DIGEST` is in the printed line. Type the passphrase of the key file. Without `--expect-last` and `--accept-not-run 3` the check does not pass (exit code 3). `ritueel status` then exits 10 until a check passes. Result: the copy passed.
8. **Check the history.** Run `ritueel --dir DIR check history`. Result: no finding.

The `.asc` file in the trust set is your new public certificate. Nothing has published it; [`ritueel keys publish`](after-a-ceremony.md#your-public-openpgp-key-to-the-keyservers) does that when you ask. Keep the original key in your own OpenPGP program, and keep the export file offline: it holds your secret key, and ritueel did not change it.

A run reads the history again right after it wrote its attempt, before the key signs. If another attempt is open, or the history moved, it stops with nothing signed (the step `look-again`) and `close` settles it. It reads once more right before the record is written, and stops with no record. The new trust set then stands, and no record lists it. `close` settles a change, and lists that set. It refuses an adoption, so the way on is a new bundle. On one computer a second command that writes to the bundle is refused before that (`bundle-in-use`), and changes nothing. So this is for a bundle on a drive that two computers share. It does not cover two copies of a bundle: work in one copy, from one computer.

**If a run stops** after its attempt was written, the bundle keeps an open attempt, and `apply` refuses that bundle from then on. In this order: read what `apply` printed, which says what stands in the bundle and in the key directory; make sure the run has ended; run `ritueel status`, which shows the attempt as critical and gives the name of the ceremony; run `ritueel close NAME --reason "<why>"` (the reason is stored in the bundle: put no secret in it) and confirm with the first eight characters of the plan digest; then, when the text of `close` says that `apply` can be run again (it names what stands in the way if not), make the plan again in this same bundle: for an adoption run `ritueel apply --plan-only --import FILE` and `ritueel apply --import FILE --key-dir KEYS` with the same export file and a fresh key directory, and for a change run `ritueel apply --plan-only` and `ritueel apply --key-dir DIR`, which take no export file. That makes a new plan; the old plan is never run again. A refusal before the attempt (exit code 3, 4 or 2) writes no attempt: fix what it names and run again.

- **A stopped adoption.** Run the new adoption with `--import FILE` and a fresh key directory. `close` is built for a stop that left no root file and no trust set standing; for another stop it refuses with `set-stands`, that case is not built, and the way on is a new bundle made with `ritueel new --template personal` and the same wanted files. The old key directory holds an encrypted copy of the key under the passphrase chosen then, and revocation signatures that no record lists; it is refused for the new adoption and is never the copy for the restore check. You decide what to do with it.

After the adoption you can move to two main keys on root cards: [Main keys on root cards](main-keys-on-cards.md). It is built, and proven with test keys only.

## Day-to-day subkeys

Built: a subkey that you made elsewhere, with its private key in a file, can be added to an adopted key. Put its request in `requests/<name>/`, beside a wanted delegation of the same name, and run `ritueel apply --key-dir DIR` with the key directory of the adoption. The steps and the refusals are in [adding a subkey made elsewhere](/reference/personal-openpgp/#adding-a-subkey-made-elsewhere).

Built: a signing subkey and an authentication subkey can be made on a day-to-day card, one set per card ([the steps](#make-a-key-on-your-day-to-day-card)). Built: an encryption key for mail ([below](#encrypted-mail)). A subkey is renewed only under a published key on a root card, and only when `ritueel` made it on a card; the replacement of a signing or authentication subkey under an adopted key is not built. The touch setting of each key is your choice; what each choice costs is written here when stage one is built ([issue #18](https://github.com/truvity/ritueel/issues/18)).

## Make a key on your day-to-day card

While ritueel is this early, start with a test key and a spare card. A [test key](/reference/personal-openpgp/#a-test-key) is made in a bundle from `ritueel new --template personal --test-root`, and its card file has the kind `rehearsal`. A real key later uses your day-to-day card, with the kind `day-to-day`. A run with a test key and a rehearsal card worked on 2026-12-25, with touch `off` and with touch `on` ([the measurements](../research/yubikey-openpgp-touch-and-x25519-load-2026-12-25.md)). A run with touch `cached` has not been tried on a real card.

You need a test bundle with its adopted key and key directory ([Drill](#drill) says how to make one). You also need a card with an OpenPGP applet, firmware 5.7.4 or newer, and an empty slot for each new key.

1. **Change the user PIN.** On a new card, change only the user PIN, with your card maker's tool, for a YubiKey `ykman openpgp access change-pin`. ritueel refuses the factory user PIN and never changes the user PIN. Leave the Admin PIN at the factory value: step 4 replaces it. If you changed it before, have it at hand. Keep the user PIN in your password manager. Result: the card has your own user PIN.
2. **Write the card file**, `want/cards/day-test.yaml`, with the serial number that `ykman list` shows:

   ```yaml
   version: 1
   serial: "00000000"
   kind: rehearsal
   applications: [openpgp]
   ```

3. **Write the delegation**, `want/delegations/daily.yaml`. There must be no folder `requests/daily/`. The member `touch` (`on`, `off` or `cached`) is what makes the card create the key:

   ```yaml
   version: 1
   type: openpgp-subkey
   root: openpgp
   capability: sign
   card: day-test
   touch: on
   ```

   For an authentication key, write a second delegation with `capability: authenticate`. Result: the wanted files say which keys, on which card.
4. **Set up the card.** ritueel [sets a random Admin PIN](/reference/cards/#setting-up-the-admin-pin) on the card once and keeps it in a sealed file, in a ceremony of its own. Plug in the card. Run `ritueel --dir DIR apply --plan-only`, then `ritueel --dir DIR apply history/<ceremony>/plan.json`, with no `--key-dir`. Type the first eight characters of the digest. Type a new passphrase for the sealed file, twice: a passphrase of its own, one that opens nothing else. Write it down, apart from the bundle. Then type the Admin PIN that the card has now, or press Enter alone for the factory PIN. A wrong PIN spends a try. Then copy the bundle to another disk or stick now: the sealed file is the only copy of the new PIN; commit it when you are at a computer with git. Result: the card has a random Admin PIN, sealed in `sealed/cards/`.
5. **Make the plan of the key.** Run `ritueel --dir DIR apply --plan-only --key-dir KEYS`. It needs no card. Read what it says about each slot of the card. Result: a plan and its digest.
6. **Run it.** Plug in the card. Run `ritueel --dir DIR apply history/<ceremony>/plan.json --key-dir KEYS`. Type the first eight characters of the digest, then the passphrase of the key file, then the user PIN. ritueel reads the Admin PIN from the sealed file. It first tries the passphrase of the key file on that file, and then asks for the file's own. A wrong PIN spends a try.
7. **Touch the card when ritueel asks.** Result: the key is born on the card, its attestation is checked, the request stands in `requests/daily/`, and your primary key binds it. The new certificate is in the newest trust set.
8. **Check.** Run `ritueel --dir DIR check history`. Then follow the next steps that `apply` printed.

In steps 4 and 6, with several cards connected, add `--card-port PORT`; ritueel lists the ports. If it says `card-held`, run `gpgconf --kill scdaemon` and run the command again.

**If a run stops or is killed**, unplug the card first: it may stay verified until it loses power. Then run `ritueel status`, which gives the name of the ceremony, and `ritueel close NAME --reason "<why>"`. Then make a plan and run it again. If the run said that the card refused its Admin PIN, raise `admin_pin_generation` in the card file before that. A request that stands is bound with no new key, so do not rename its delegation. A half-made key on the card is named in the new plan and replaced.

## Encrypted mail

One encryption key serves all your day-to-day cards. It is made in software, so it can be copied. A backup of it stays in the bundle, so a lost card does not lose your old mail.

**Measured on one spare card with a test key:** the load worked, and GnuPG 2.4.8 decrypted through the card with touch off ([2026-12-25](../research/encryption-key-on-a-card-2026-12-25.md)). A decryption with a real touch worked in a [rehearsal](../research/rehearsals-on-real-cards-2026-12-27.md), through a test program. **Not proven yet:** GnuPG with a touch, and a mail program. Use a [test key](/reference/personal-openpgp/#a-test-key) and a spare card while ritueel is this early. The key ends after about 13 months; under an adopted key its renewal is not built.

You need an adopted key, `encryption: true` in `want/roots/openpgp.yaml`, and a card file of each card, with `applications: [openpgp]`. A card may also set `decryption_touch` to `on` (the default: a touch for every decryption) or `cached` (one touch lasts 15 seconds).

**The decryption slot of each card must be empty before its first load.** Plug the card in and run `gpg --card-status`: the line `Encryption key` says `[none]`. Then run `gpgconf --kill scdaemon`. A key there may be your own older encryption key, moved there by GnuPG. It may be the only copy that reads your old mail. ritueel refuses such a card (`slot-occupied`) and does not overwrite it: keep it as it is, and use another card.

1. **Set up each card**, and make any signing or authentication key that is due, as [above](#make-a-key-on-your-day-to-day-card). Result: `apply` has nothing else to do first.
2. **Make the key.** Run `ritueel --dir DIR apply --key-dir KEYS`. No card is needed. Type the first eight characters of the digest, then the passphrase of your key file, then a new passphrase for the backup, twice. Choose one that opens nothing else. Write it down, apart from the bundle: no recovery key is printed. Result: the key is bound to your primary, and its backup is in `sealed/encryption/`.
3. **Copy the bundle to another disk or stick now.** The backup is the only copy of the key. Commit the bundle when you are at a computer with git.
4. **Load a card.** Plug it in and run `ritueel --dir DIR apply`. Type the first eight characters, then the passphrase of the backup, and that of the card's sealed file when asked. Touch nothing. Result: the card holds the key.
5. **Load the next card** the same way. No main key is needed. Every card gets the newest key.
6. **Tell GnuPG.** Import the certificate of the newest trust set, then run `gpg --card-status`. Do this only after a card holds the key: senders then encrypt to it.

**To replace the key**, add `encryption_generation: 2` (then 3, and so on) to the root file, and run steps 2 to 6 again. Your cards then hold the new key only. Read old mail from the old backup, as below.

**If a run stops**, run `ritueel status`, then `ritueel close NAME --reason "<why>"`, then `apply` again ([the details](/reference/personal-openpgp/#the-encryption-key)). If the run said that the card refused its Admin PIN, do not simply run `apply` again. First raise `admin_pin_generation` in the card file: otherwise the next run sends the same PIN and spends a try.

### Open a backup by hand

Use this to read old mail after a replacement, or to decrypt with no card. You need `age`, `jq` and GnuPG.

1. Use a throw-away GnuPG home, unless you mean to keep the key in your own: `export GNUPGHOME=$(mktemp -d)`.
2. Import the key: `age -d sealed/encryption/<file> | jq -r .openpgp | gpg --import`. `age` asks for the passphrase of that backup.
3. Import the certificate of the newest trust set: `gpg --import trust/<folder>/<fingerprint>.asc`.
4. Decrypt: `gpg --decrypt message.asc`.

Do not add `--batch` to the import in step 2: GnuPG 2.4.8 sometimes rejects a key imported that way with `Bad secret key`. The backup is not damaged. Make a new throw-away home and import again without `--batch` ([measured 2026-12-25](../research/encryption-key-on-a-card-2026-12-25.md#the-backup-that-did-not-open)).

The imported key has **no passphrase** in GnuPG. Anyone who reads that home reads your mail. Set one with `gpg --edit-key <fingerprint>` and `passwd`, or remove the home when you are done. ritueel's tests run steps 2 to 4 on an empty home with a made-up key; they do not set a passphrase. If your own home already has a card stub for this subkey, GnuPG may ask for the card: a throw-away home avoids that.

## Every year

`ritueel apply` renews what is due under a published key on a root card: it binds the subkeys again for another 13 months, and extends the published key when a new end would pass its own ([a renewal](../reference/ceremony-record.md#a-renewal)). Under an adopted key the renewal is not built. In both cases, when you add a subkey and your primary key has ended, or would end before the subkey, the same ceremony extends the primary first. A published key then ends 36 months after the ceremony. For an adopted key, to choose the new end, write it as `valid_until` into `want/roots/openpgp.yaml` before you run `ritueel apply`, at most 36 months ahead. If that day is too early, ritueel takes the shortest extension that covers the subkey, and the plan shows it. `ritueel status` warns at 6 months, 3 months and 30 days before the adopted primary key ends. The warning at 60, 30 and 14 days before the binding ends is planned.

## Change your name or address

Adding a new user ID and retiring the old one is a ceremony, not a new key: the primary certifies the new user ID, and the old one gets a revocation that says it is no longer valid. Your fingerprint and everyone's trust in it stay. Planned for M3; the wanted file of the user IDs is proposed ([issue #18](https://github.com/truvity/ritueel/issues/18)). You will edit the wanted user IDs and run `ritueel apply`; it will write the plan, and you will type the first eight characters of its digest. A user ID you published cannot be withdrawn; see [After a ceremony](/guides/after-a-ceremony/).

## How you know it worked

- `gpg --list-keys` shows the primary key with the subkey, and `gpg --card-status` shows the subkey on the card.
- Unplug the card and signing fails.
- `ritueel check restore` passes on each copy, which opens the key file and the two revocation files, with the steps that cannot run accepted by number.

## When something goes wrong

- **The card is lost.** Without the PIN it is locked after three tries. Use the primary key to revoke the subkey and bind a new one on a new card; remove the old public key from every service that lists it ([Revoke a key](/guides/revoke-a-key/)). With main keys on root cards, `ritueel revoke --card` does the revocation ([a day card is lost](/guides/main-keys-on-cards/#a-day-card-is-lost)).
- **You replace a subkey that is safe.** Retire it with a revocation for the reason "superseded", dated on the day of the switch, or let it expire; use "compromised" only for compromise. Keep the old key in your keyring: `git verify-tag` fails for a revoked and for an expired key alike (measured 2026-11-10, [the measurements](/research/openpgp-subkey-retirement-2026-11-10/)). How to check old tags is not yet measured.
- **The primary key's file is lost.** Open the copy. If every copy is gone, only the stored revocation signature remains: publish it, and start again with a new key.
- **The primary key is stolen.** What opens the key file (a root card named to open it, the recovery key's passphrase, or the file's own passphrase) is all that stands in the way. Publish the *compromised* revocation signature and make a new key.

## Drill

Make a throw-away bundle with `ritueel new --template personal --test-root` (the spelling of `--test-root` is proposed). Make a throw-away key in a scratch `gpg` home: run `gpg --homedir <scratch folder> --full-generate-key` and answer `Real name: Example Person`, `Email address: person@example.org` and `Comment: TEST ONLY`. The user ID is `Example Person (TEST ONLY) <person@example.org>`. In `ritueel.yaml` write `name: Example Person (TEST ONLY)` and the same address. Export the key and adopt it with `ritueel apply`. It is a [test key](/reference/personal-openpgp/#a-test-key): its subkeys go on a rehearsal card only. Then bind a subkey on a rehearsal card, import the certificate into a scratch `gpg` home, sign and verify a file, then revoke the subkey with the reason "compromised" and see the signature fail to verify with `sqv` (a "superseded" revocation fails only the signatures dated after it). Nothing real is touched.
