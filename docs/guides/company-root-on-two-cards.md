---
title: A company's root on two cards
description: Make the root of a company on two root cards, check it, keep its files and papers, and know what to do when a run stops or a card is lost.
sidebar:
  order: 9.6
---

*Built. It passed a [rehearsal on real cards](../research/rehearsals-on-real-cards-2026-12-27.md) with test keys, on one card model and firmware. No real ceremony has been held, and there is no signed release: this is an early program. [Adding a root key](#add-a-root-key), also after a card was lost, and [ending an old one](#end-the-old-root-key) are tested with simulated cards only and are in no release yet.*

At the end a company has two root keys, `A` and `B`, each on its own card. Each has an X.509 root certificate, an OpenPGP primary key and, with recovery keys, a backup recovery key. One root list names both. You also have revocation files outside the bundle and two paper copies of each recovery key. With recovery keys, a third recovery pair is made in software, in one file outside the bundle. The formats are in [Ceremony records](../reference/ceremony-record.md#the-plan-of-the-birth-of-a-companys-root).

Read the whole page before you start. A run that stops is not resumed.

**Know this too.**

- After its birth the root has certified nothing. `ritueel apply` signs [an intermediate](../reference/ceremony-record.md#an-intermediate) from a request with a proof, or from [a plain request](../reference/hand-off-contract.md#plain-requests) when you allow one and set its limits. That is proven with simulated cards and test keys only, and no release has it yet.
- The root list expires after 13 months, and a host that checks it then refuses it. [Renew it each year](#renew-each-year), from 4 months before it ends. `ritueel status` warns before the list ends, but only when you run it: write the date down too.
- If a write is cut, for example when a USB stick is pulled or the power fails, the bundle can be left broken. This is not yet proven on a real stick ([the bundle](../reference/bundle.md)). Keep a copy of the bundle.

## What to have ready

- **Two root cards.** A third is not needed. Each has a PIN that you set ([Prepare a root card](prepare-a-root-card.md)) and is adopted in your personal bundle: a key of that bundle with the role `published` or `standby` names it. So do steps 1 and 2 of [Main keys on root cards](main-keys-on-cards.md) first, and then finish its steps 3 to 5: while the birth of your own two keys is due, `apply` in `PERSON` plans it before it answers a company's request. The company uses another row of the same cards. The one-time password application (OTP) is off.
- The personal bundle that adopted both cards, committed, and the passphrase of each card's sealed file in it.
- A Linux computer and a terminal that has an alternate screen. `TERM` is not `dumb`, and standard error is not redirected. `apply` keeps its memory out of swap: see [protection of secrets](/reference/cli/#protection-of-secrets).
- One card reader, or two. With two cards plugged in there is no swap. The company's birth works with one. You need two USB ports, or a hub, for what comes first. The birth of your own two keys needs both root cards at once. Making your daily keys needs two cards at once too.
- **Paper and a pen:** two sheets for each recovery key, and about 10 minutes for each key.
- **Two places for the cards**, apart from each other. One card and one paper copy of each key go to each.
- **Two other places for the revocation files**, not with a card: for example a password manager and a USB stick that is kept elsewhere.
- **An empty folder outside the bundle, on a USB stick.** Call it `REV`. It must not be inside the bundle or its repository.
- New passphrases, written down apart from the bundle.
- **A passphrase for the file of the pair in software**, used for nothing else. You write it on paper. The file may lie in a password manager, and the passphrase is never stored there.
- **If you made the pair before** ([Make a recovery pair for backups](make-a-recovery-pair.md)): instead, its closed file, its passphrase from your paper and its label. Put the file in a folder that is not `REV` and not in the bundle. The birth takes this pair over and writes, copies and changes no file of it.

`DIR` is the company bundle. `PERSON` is the personal bundle. Run one command at a time.

## Steps

1. **Make the bundle.** Run `ritueel new DIR`. In `DIR/ritueel.yaml`, write the company's `name` and `release_address`: both are signed into the keys. The `name` has 1 to 45 characters: ASCII letters (A to Z, a to z), digits, single spaces and hyphens, with no space at the start or the end. Add:

   ```yaml
   root_keys:
     - {label: A, card: root-a}
     - {label: B, card: root-b}
   backup_recovery: true
   ```

   If you made the pair in software before, add its label, the 52 characters that `check recovery-pair` prints:

   ```yaml
   software_recovery_pair: LABEL
   ```

   Write `want/cards/root-a.yaml`, and `root-b.yaml` for the other card:

   ```yaml
   version: 1
   serial: "12345678"
   kind: root
   applications: [piv]
   other_rows: [2]
   ```

   `serial` is the card's own. `other_rows` names the rows of the card that the personal bundle holds. Commit the bundle. Result: the wanted files say which keys, on which cards.
   For a root without a GPG key for releases, read [A certificate root without a GPG release key](#a-certificate-root-without-a-gpg-release-key) now.
2. **Ask for the card secrets.** Run `ritueel --dir DIR apply`. It needs no card. Result: a folder `requests/card-secrets-CARD/` for each card.
3. **Answer each request.** Copy one request folder by hand into `PERSON/requests/`. Run `ritueel --dir PERSON apply`. Type the digest characters, the passphrase of that card's sealed file, and a new hand-over passphrase twice. Copy the answer file back into the same folder of `DIR`. Do the same for the other card: one run answers one request. Result: each folder of `DIR` holds a request and an answer.
4. **Read the plan.** Run `ritueel --dir DIR apply --plan-only`. Read every line, above all the name and the address. Result: it lists what to have ready, the order of the cards, the signatures, the touches and the files.
5. **Run the birth.** Plug in both root cards, or one. Run `ritueel --dir DIR apply --revocation-dir REV`, and with a pair that you made before also `--recovery-software FILE`, its closed file. Follow the order below. Result: the keys are on the cards, and the last words say what to do next.

## A certificate root without a GPG release key

*Built, and tried with simulated cards only. It is in no release yet.*

A root can be for certificates only. Then no OpenPGP key is made on the cards. Choose before the birth: the choice cannot be changed later, and a GPG key cannot be added to this root.

In step 1, run `ritueel new --certificate-only DIR`. It writes `certificate_only: true` and the two entries of `root_keys`, and no `release_address` and no `want/roots/openpgp.yaml`. Set the `name`, add `backup_recovery: true` for recovery keys, and write the two card files.

You choose where the cards come from:

- **The cards of your personal bundle.** Write `other_rows: [2]` in both card files and follow steps 2 and 3 as above.
- **Cards that this bundle prepares.** Leave `other_rows` out of both card files. You need no personal GPG key and no personal bundle. Skip steps 2 and 3, and run `ritueel --dir DIR apply` once for each card: it adopts the card (a new random PUK and management key, sealed in a file of the bundle under a passphrase that you choose, and OTP off). The birth then asks the passphrase of each of those files. Each card needs a PIN that you set ([Prepare a root card](prepare-a-root-card.md)). This bundle does not yet give its card secrets to another bundle.

The other steps are the same. This is different:

| | With a GPG release key | Certificate root only |
|---|---|---|
| Touches with recovery keys | 27 | 17: 8 on `root-a`, 9 on `root-b` |
| Touches without recovery keys | 21 | 11 |
| What you compare before `yes` | fingerprints and SHA-256 of the public keys | SHA-256 only |
| Files in `REV` for each key | two revocation files and one removal authorisation | one removal authorisation |
| Touches of a renewal | 3 | 2 |
| Touches to sign an intermediate | 5 | 4 |
| Files to publish | four | three, without `keyring.gpg` |

A bundle with this root cannot be read by version 0.1.0 or 0.2.0.

## What the screen asks, in order

Nothing that you type at a question is shown, but for the lines of a paper.

1. The first eight characters of the plan digest.
2. The hand-over passphrase of the answer for `root-a`, then for `root-b`. With a pair that you made before, then the passphrase of its file, once (three tries). The file is opened and its label compared with `ritueel.yaml` before any card is touched and before anything is written.
3. A new passphrase for the sealed file of `root-a` in this bundle, twice, then for `root-b`. It is not a hand-over passphrase.
4. With recovery keys and no pair made before, a passphrase for the file of the pair in software, twice. It is none of the passphrases above.
5. For `root-a`: touch the card when it blinks, to check its management key, then type its PIN. With one reader, swap to `root-b` and press Enter. For `root-b`: the same touch, then its PIN.
6. After a stopped birth only: the word `delete` for the keys that it left.
7. **The papers**, one key after the other, on a screen of their own. Press Enter and the paper is shown. Write its head and its eight lines on both sheets. Press Enter: it is not shown again. Then type the eight lines of the first sheet, and of the second. Type `new` to throw a paper away and get another.
8. The keys are made, those of `B` first, then those of `A`. Touch the card each time it blinks.
9. The fingerprints of every new key. Compare them with what the screen showed above, and type `yes` in small letters and press Enter. You have one try: any other answer stops the run, and these keys are not used; with recovery keys, the papers that you wrote in this run are then of no use. Nothing is signed before that.
10. The signatures of `A`, then those of `B`. Touch each time.

With one reader there are three swaps, and the screen names the card each time.

## The touches

| Card | With recovery keys | Of them for signatures |
|---|---|---|
| `root-a` | 13 | 5 |
| `root-b` | 14 | 6, the root list last |

Without recovery keys there are 21 touches in all. The run numbers each touch. After a stopped birth the plan says `at most N`, because fewer touches may be needed. The first two touches of the run say it too.

## Check that it worked

- `ritueel --dir DIR check history` has no finding.
- `ritueel --dir DIR apply --plan-only` says `nothing to apply`.
- The run printed the fingerprint, the pin and the certificate end of each key, and when the root list expires. Write them down.
- `ritueel --dir DIR status` shows both keys, the root list and the card of the year, with exit code 0.

The run publishes nothing.

## What to do at once

1. `REV` on its stick is the first copy of the revocation files. Make a second one in the other place. Check both copies with `sha256sum` against the lines that the run printed. Do not open them with `gpg --import`: that marks a key as revoked in your own keyring.
2. With recovery keys (and no pair made before, which wrote no file), move `recovery-software.age` out of `REV` to where you keep it, for example a password manager. Check the copy with `sha256sum` against the line that the run printed for it, which `transcript.txt` holds too. Do not keep the file only inside a backup that this pair opens.
3. Take one card and one paper copy of each key to each of the two places. Keep `REV` and its copy away from both.
4. Delete the two `.age` answer files in `DIR/requests/`.
5. Copy the bundle to another disk or stick now; commit it when you are at a computer with git.

## What to keep, and where

| Thing | Where | Why |
|---|---|---|
| The two cards | one in each place | One loss must not take both keys. |
| Paper copies of the recovery keys | one of each key in each place | A recovery key is its card **and** its paper. No attestation covers the paper half. |
| Revocation files and removal authorisations | two copies, apart from the cards and the bundle | They end a key. Whoever has one can end a key, but cannot sign with it. |
| `recovery-software.age`, the pair in software | for example a password manager, apart from the cards | It opens a backup alone, so it needs no card and no paper. |
| Its passphrase | on paper, never in the password manager that holds the file | Whoever has both can read every backup. |
| Card PINs and sealed passphrases | written down, apart from the bundle and the cards | Without them a card cannot be used. |
| The bundle | its git repository and a backup | It holds the certificates, the sealed files and the history. |

## Renew each year

*Proven on real cards with test keys ([rehearsal](../research/rehearsal-of-the-renewals-on-real-cards-2026-12-28.md)), with the card of the year; the other card, `--with`, was tried with simulated cards only.*

Once a year, from 4 months before the root list ends, sign the root again with one card. The keys stay, and no key is made. `ritueel --dir DIR status` says when this is due, and warns 60, 30 and 14 days before the list ends (exit codes 10, 11 and 12). It reads the bundle only, and needs no card.

1. In the company bundle run `ritueel --dir DIR apply --plan-only`. Before the renewal is due, it says from which day it is, and which card signs then: the two cards take turns.
2. Read the plan, then run `ritueel --dir DIR apply` at a terminal. Plug in the card that the plan names; leave the other one where it is kept. Type its PIN once and touch it three times, each time after the line that names the touch.
3. Commit, and publish from the new `trust/` folder, before the old root list ends: `ca-bundle.pem`, `root-list.json`, `root-list.jws` and `keyring.gpg`. Hosts and users who trust the root need the new files.

If the card of the year cannot be used, run `apply --with CARD --reason "<why>"`, where `CARD` is the name of the card file of the other card. The reason is recorded.

If the run stops, close it with `ritueel --dir DIR close NAME --reason "<why>"` and run `apply` again. It asks for all three touches again. Publish nothing from the stopped run.

## Add a root key

*Built, and tested with simulated cards only. No release has it yet.*

Do this when one root key is left after a loss, when you want a third key, or when a new key is to replace an old one. The new key is made on a card of its own. The keys that you have stay as they are, and this ceremony ends none of them.

You need **the card of every root key** and its PIN, the new card and its PIN, and a new empty folder outside the bundle. Call it `REV` again. When a root card is lost, [revoke its key](lost-root-card.md#steps-for-a-companys-root) first.

1. **Ask for the key.** Add an entry to `root_keys` with a label that no root key of this company ever had, and write the file of its card. Take the entry of a revoked key out.

   ```yaml
   root_keys:
     - {label: A, card: root-a}
     - {label: C, card: root-c}
   ```

   To replace a key that still works, leave its entry there and say so in the new one: `{label: C, card: root-c, replaces: A, overlap_until: "2027-12-31"}`. Until that day both keys are to sign. Choose the time that your slowest host needs. After that day you [end the old key](#end-the-old-root-key).
2. **Get the secrets of the new card,** as at the birth: run `ritueel --dir DIR apply`, let the bundle that adopted the card answer the request, and copy the answer back. When your personal bundle has not adopted the card yet, write its card file there, without `other_rows`, and copy the request there. `apply` then adopts the card first, and answers the request when you run it again. No main key of your own has to be on the card. In a [certificate root](#a-certificate-root-without-a-gpg-release-key) whose bundle prepares its own cards, `apply` adopts the new card instead.
3. **Read the plan.** Run `ritueel --dir DIR apply --plan-only`. Its first line names the cards that you need. It also says which old key vouches for the new one: the key on the card of the year. For another card, give `--with CARD --reason "<why>"`.
4. **Run it.** Run `ritueel --dir DIR apply --revocation-dir REV`. The cards are used one after the other, and the screen names each. Each old card is asked for its PIN first. Then the new card makes its keys. Compare them and type `yes`. After that the old cards and the new one sign.
5. **Keep and publish.** Store the files of `REV` in two places, apart from the cards. Copy the bundle. Publish the files that the last words name: every host that trusts the root needs the new root list.

If the run stops, the old keys have lost nothing. Close it with `ritueel --dir DIR close NAME --reason "<why>"`, take a new label for the new key, and run `apply` again. Publish nothing from the stopped run. In a root with a GPG release key, an old key may have signed the new GPG key already. Nothing can revoke that signature, so `close` names its file and the day that it ends: give that file and the key to nobody.

## End the old root key

*Built, and tested with simulated cards only. No release has it yet.*

Do this when the day that you wrote for the old key is over. The key then leaves the root list for ever, and its label never returns. It is not revoked: what it signed before is not called false.

You need **the card of every root key** and its PIN, the old one too. No new folder is needed: no key is made. When the card of the old key is lost, [revoke that key](lost-root-card.md#steps-for-a-companys-root) instead.

1. **Move every service first.** Run `ritueel --dir DIR status`. It names each service that still depends on the old key alone (`still-needed`). Bring a new request of that service over the same key and run `ritueel --dir DIR apply`. Another root key signs it: a key that has an end day signs no request by itself while another key can. The plan and the record say why another card signs. Do not name the old card with `--with`: the new certificate would keep the old key for as long as it is valid, and the plan warns of that. The certificate must be valid for 30 more days when the old key ends. Take out the wanted file of a service that is gone; its last certificate holds the old key until it ends.

   The yearly renewal still goes by the card of the year, the old one too. To keep the old card out of it, give `--with CARD --reason "<why>"`.
2. **Check your machines.** ritueel cannot see which machines trust only the old certificate. Every one needs the files that you published when the new key was added.
3. **Read the plan.** When the day is over in UTC, run `ritueel --dir DIR apply --plan-only`. It says which key ends, which keys stay, and the cards that you need. It also names each certificate that another root key gave to the old one, and that is now revoked, so that nobody trusts the old key through another. A request, a new root key and a renewal that are due come first.
4. **Run it.** Run `ritueel --dir DIR apply`. The cards are used one after the other, and the screen names each. Type each PIN once.
5. **Publish.** Commit the bundle, and publish the files that the last words name. A host that holds the old list takes the new one, and trusts the old key until then. Keep this root list published. A host that is behind takes it first.

To end a key on another day, or to have one root key less, write the day and the reason at the key itself: `{label: A, card: root-a, retire_on: "2027-10-31", retire_reason: "The office moves"}`. The last root key never ends.

If the run stops, the old key is as good as before. Close it with `ritueel --dir DIR close NAME --reason "<why>"` and run `apply` again. Publish nothing from the stopped run.

After this, nothing on the old card has changed: its key is still there and signs nothing for the company. Keep that card, or destroy it by the rules of your company. The entry of the old key in `ritueel.yaml` and the file of its card may stay or go, also when the entry of the new key still says `replaces`.

## When it stops

A birth is never resumed. Do not publish anything from a run that stopped.

1. Destroy the sheets of that run, if a paper was shown. They open nothing.
   Delete the `recovery-software.age` that this run wrote into `REV`, if it wrote one, and no other file of that name: it opens nothing, and the next birth makes a new pair. **A file of a pair that you made before is never deleted:** the run did not write it, the pair is as good as before, and the next birth takes it over again.
2. Unplug the cards. If the run left an attempt, run `ritueel --dir DIR close NAME --reason "<why>"`. The error and `apply --plan-only` name it. Commit.
3. Run `ritueel --dir DIR apply --plan-only`, then `apply` again with a new empty folder. The same answers serve. The plan names the keys that the stopped run left on the cards, and deletes them when you type `delete`.

A wrong PIN, a wrong PUK or a wrong management key spends a try of the card. Check what you type before you run again.

## When a card is lost afterwards

- **Its recovery key is gone with it.** The other key's recovery key stays.
- **Its key is ended with its files.** Fetch the revocation file and the removal authorisation of that label from one of your two copies. If the files and the card or its PIN are both lost, that key cannot be revoked. Nor can it leave the root list without its own signature.
- **Revoke the key at once.** Follow [the steps for a company's root](lost-root-card.md#steps-for-a-companys-root). They need those two files, the other root card and its PIN. A certificate root has the removal authorisation only: leave `--material` out.
- **One root key is left then.** The [yearly renewal](#renew-each-year) goes on with its card. Keep that card safe: losing it too ends this root. Then [add a root key](#add-a-root-key) on a new card, soon.

## Sources

- The steps: the end-to-end tests of the command on simulated cards, [record 0003](../decisions/0003-root-cards.md) and [record 0007](../decisions/0007-changing-and-losing-a-root.md).

Checked against the repository: 2026-12-30.
