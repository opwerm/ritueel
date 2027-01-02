---
title: Main keys on root cards
description: Move your own OpenPGP key to two main keys born on root cards, make new daily keys, and replace a lost card.
sidebar:
  order: 9.5
---

*Built. It passed a [rehearsal on real cards](../research/rehearsals-on-real-cards-2026-12-27.md) with test keys, on one card model and firmware. No real ceremony has been held, and there is no signed release: this is an early program. Before a real root card is used, [record 0008](../decisions/0008-a-persons-own-key.md) asks for a rehearsal with two spare cards: do yours with your own cards.*

At the end you have two new main keys on two root cards: one to publish and its standby. You also have new daily keys under the published one. This guide is for a person who has already [brought their own key under ritueel](personal-openpgp.md#if-you-already-have-a-primary). That key is `A` here. The new keys are `B` (published) and `C` (standby). If you have no OpenPGP key yet, read [With no key before](#with-no-key-before) first: it says what is different for you. The formats are in [Personal OpenPGP](../reference/personal-openpgp.md#stage-two-primaries-born-on-root-cards).

**Know this before you start.**

- The certification between main keys, and the new daily and encryption keys, end after about 13 months. `ritueel apply` [renews them](../reference/ceremony-record.md#a-renewal) when they are due, from 4 months before the end, with the root card of the published key. `ritueel status` says then that a renewal is due, and warns at 60, 30 and 14 days before an end. It only speaks when you run it, so write the date down.
- If a write is cut, for example when a USB stick is pulled or the power fails, the bundle can be left broken. This is not yet proven on a real stick ([the bundle](../reference/bundle.md)). Keep a copy of the bundle and make it again after each step.

For six months, or as long as you choose, both `A` and `B` are alive. This is the *overlap*: people move to `B` while your old cards still work. After that you [end `A`](#end-the-old-key).

## Before you start

Use a Linux computer. `apply` keeps its memory out of swap by itself on a usual desktop, and says what to do where it cannot ([protection of secrets](/reference/cli/#protection-of-secrets)).

You need:

- the personal bundle, committed, and the key directory `KEYS` of `A` with its passphrase;
- two root cards, each with a PIN that you set ([Prepare a root card](prepare-a-root-card.md)), and a third for a later standby;
- a day-to-day card for the new daily keys, not one that holds a key of `A`, with a user PIN that you set;
- an empty folder `REV` outside the bundle, for the revocation files;
- two places for a copy of the revocation files, apart from the bundle and the cards;
- two USB ports, or a hub. The birth of `B` and `C` needs both root cards plugged in at the same time. Making daily keys needs the day card and the root card of `B` at the same time.

`DIR` is the bundle. Run one command at a time. After every step, copy the bundle to another disk or stick now; commit it when you are at a computer with git. A command that writes asks you to type the first eight characters of the digest of its plan.

## Steps

1. **Ask for the two keys.** In `ritueel.yaml`, add `piv` to `policy.stores`. Write a card file for each root card, `want/cards/root-a.yaml` and `root-b.yaml`, with `version: 1`, `kind: root`, `applications: [piv]` and the card's `serial`, in quotes. Add two entries to `keys` in `want/roots/openpgp.yaml`. `overlap_until` is the day the overlap ends:

   ```yaml
     - {label: B, role: published, card: root-a, replaces: A, overlap_until: "2027-06-30", user_ids: [person@example.org]}
     - {label: C, role: standby, card: root-b, user_ids: [person@example.org]}
   ```

   In the same file, write `encryption: true`. A bundle that has an encryption key of `A` already also needs a higher `encryption_generation`: write one more than that key has. The key is made in step 11, under `B`.

   You can write the files of step 7 now too. What is for `B` waits for its birth, and `apply` says so ([what waits](../reference/personal-openpgp.md#what-waits-for-the-birth)).

   Result: the wanted files say which keys, on which cards.
2. **Adopt each root card.** Run `ritueel --dir DIR apply` and plug in the card that the plan names. Type the digest characters, then a new passphrase for this card's sealed file, twice. Press Enter alone for a factory PUK and management key. Touch the card once. Then run `apply` again for the other card. Give each file a passphrase of its own, and write it down apart from the bundle. Result: each card has a random PUK and management key, sealed in `sealed/cards/`.
3. **Read the plan of the birth.** Run `ritueel --dir DIR apply --plan-only`. Result: it says `makes two new main keys`, lists what to have ready, and counts the touches of each card.
4. **Make the two keys.** Plug in both root cards, and unplug every card that takes no part. Run `ritueel --dir DIR apply --key-dir KEYS --revocation-dir REV`. When a root card is missing, or another card is connected, the run says which one and waits until you change it. Another YubiKey must go, because it can type characters when it is touched, and they would go into a question that has one try. Type the digest characters, then, when asked, the passphrase of `A` and that of each sealed file. Then, for each card, touch it when it blinks and type its PIN. These first two touches come before anything is made. If you miss one, the run ends, no card is changed and there is nothing to close: run `apply` again. A touch that you miss later stops the birth. Touch a card each time it blinks. Compare the two fingerprints on a second device and type `yes`. Result: `B` and `C` exist, `A` certifies both, and `B` certifies `C`. `REV` holds four revocation files.
5. **Keep the revocation files.** Copy them from `REV` to your two places now. Check both copies with `sha256sum` against the lines that `apply` printed. Do not open them with `gpg --import`: that marks the key as revoked in your own keyring. When both copies check, delete the files in `REV`. Result: each file is in two places.
6. **See what is due.** Run `ritueel --dir DIR status`. It lists what is due under `B`: a signing key and an authentication key, and an encryption key. Publish nothing yet.
7. **Ask for daily keys,** if you did not do it in step 1. Write `want/cards/day-b.yaml` for the new day-to-day card, with `version: 1`, `kind: day-to-day`, `applications: [openpgp]` and the card's `serial`, in quotes. Write `want/delegations/sign-b.yaml` and `auth-b.yaml` ([the file](personal-openpgp.md#make-a-key-on-your-day-to-day-card)), with `capability: sign` and `authenticate`, and with `touch`. Use names that no earlier delegation had. Result: the wanted files ask for two keys on the new card.
8. **Set up the day card.** Plug it in. Run `ritueel --dir DIR apply`. Type the digest characters, then a new passphrase for the card's sealed file, twice. Give it a passphrase of its own, one that opens nothing else. Then type the card's Admin PIN, or Enter alone for the factory one. Result: a random Admin PIN, sealed.
9. **Make the daily keys.** Plug in the day card and the root card of `B`. Run `ritueel --dir DIR apply --card-port PORT`, with the port of the day card. Two cards are connected, so without the flag `apply` refuses and lists the ports. Type the digest characters, the PIN of the root card, the passphrase of the sealed file and the user PIN of the day card. Touch each card when asked. Result: two keys on the day card, bound by `B`.
10. **Read the plan of the encryption key.** Run `ritueel --dir DIR apply --plan-only`. Result: it says that it makes the encryption key. If it says `nothing to apply`, write `encryption: true` in `want/roots/openpgp.yaml`, as in step 1.
11. **Make it and load it.** Run `ritueel --dir DIR apply`: type the PIN of the root card, then a new passphrase for the backup, twice. Write that passphrase down apart from the bundle. Touch the root card. Commit. Compare the result with the plan on a second device, before you go on. Then unplug the root card. Plug in the day card and run `apply` again. Type the passphrase of the backup, and that of the card's sealed file when asked. Result: `apply --plan-only` says `nothing to apply`.
12. **Move to the new key.** Run `ritueel --dir DIR keys publish`: it sends `A` and `B`, after your `yes`. It does not send the standby `C`: others do not need that key before it takes over. Import the certificate files of the newest folder of `trust/` where you use the old key. Result: others can check what `B` signs, through the certification of `A`.

## With no key before

*Built, and tested on simulated cards only. No run on a real card has been made.*

You have no OpenPGP key yet. Then `B` and `C` are your first keys, and there is no `A`, no `KEYS` and no overlap ([record 0027](../decisions/0027-a-first-gpg-key-starts-on-cards.md)). If you have a key that others know, do not start this way: such a bundle cannot take that key in later.

1. Run `ritueel new --template personal --no-earlier-key DIR`. In `ritueel.yaml`, write your name and address. In `want/roots/openpgp.yaml`, write the same address in `user_ids` of both keys. The two entries stand there already, and `B` says `replaces: none`.
2. Write the two card files, as in step 1 above. `policy.stores` holds `piv` already. Put the bundle under version control.
3. Do steps 2 to 11 above, with these differences:
   - No command takes `--key-dir`. Step 4 is `ritueel --dir DIR apply --revocation-dir REV`, and it asks for no passphrase of `A`. `B` certifies `C`, and nothing certifies `B`.
   - Leave `encryption_generation` out until a takeover asks for it.
4. Run `ritueel --dir DIR keys publish`. It sends `B`, after your `yes`, and not the standby `C`.

The later sections hold for you too. Leave out `--key-dir KEYS` and what is said about `A`. After a lost published card, the entry of `C` says `role: published` and `replaces: none`, with no `overlap_until`.

Version 0.2.0 cannot read such a bundle: it refuses the history and changes nothing.

## Several day cards

One `apply` works with one card. Give each card its own card file and delegations, with names that no other delegation has.

- Write the files of all cards at once, each delegation with `touch`. `apply` takes the first card by name: it sets the card up, then makes its keys, then goes to the next card. Do steps 8 and 9 for each card. The plan names the card to plug in, and the delegations that wait for a later run.
- A delegation without `touch` asks for no key on a card. `apply` can then say `nothing to apply` although that card has no keys; it then says that no key will be made on the card, and which file needs the `touch` line.
- The encryption key is made once, in step 11, after the keys of all cards. Then load it on each card, one `apply` for each. With more than one card connected, add `--card-port PORT`.

## Check that it worked

- `ritueel --dir DIR check history` has no finding.
- `ritueel --dir DIR status` shows `B` as published, `C` as standby, and nothing due under `B`.
- A later `ritueel --dir DIR apply --plan-only` says `nothing to apply`.

`status` also tells by its exit code what is urgent. After a takeover it exits 12 until the daily keys and the encryption key are bound under the new published key. Then it exits 11 while no standby stands.

## What to keep, and where

| Thing | Where | Why |
|---|---|---|
| The key directory of `A`, if you have an `A` | two places, apart from the cards | A new standby is certified by `A` while `A` is not revoked. |
| Revocation files of `B`, `C` and any later key | two places, apart from the bundle and the cards | They end a key. Whoever has one can end the key, but cannot sign with it. |
| The standby card | apart from the published card | One loss must not take both. |
| Passphrases of the sealed files and of the encryption backup | written down, apart from the bundle | Without them a card's secrets or a key cannot be opened. |
| The bundle | its git repository and a backup | It holds the certificates, the sealed files and the history. |

A certification between main keys ends after 13 months. `ritueel apply` renews it when it is due ([a renewal](../reference/ceremony-record.md#a-renewal)). Run `ritueel apply --plan-only` from time to time, and before the first year ends.

## End the old key

*Built, and tested with test keys only. Not tried on a person's own key.*

`A` stays valid until you end it. This cannot be taken back. You need the key directory of its adoption and its passphrase, and no card.

1. Run `ritueel --dir DIR status`. Result: it says that `A` may retire. If the day is not over, or `B` has no key yet for some work, it says so.
2. Run `ritueel --dir DIR revoke A --reason superseded --key-dir KEYS`, with the folder of the key directory. Type the passphrase that you chose for it when you brought `A` along. Read what stops being valid, then type the first eight characters of the fingerprint of `A`. Commit the bundle.
3. Run `ritueel --dir DIR keys publish`. Result: people get the ended public key of `A`. No server learns of it before this step.
4. Leave the entry of `A` in the root file. To read old mail, keep the old cards, and the old encryption key where you have it: in your GnuPG, in an exported file, or in a backup in the bundle. The key directory opens no old mail: it holds the main key only.

**You wrote a day that is too far away?** Write `retire_on` with a day that is over, and `retire_reason`, at the entry of `A` in the root file. Then do step 2.

**`A` is stolen?** Do not wait. Run step 2 with `--reason compromised`. It works on any day, and also before `B` and `C` exist. Then do step 3 at once.

Afterwards, GnuPG shows every signature of `A` as made by a revoked key, older ones too. Your old Git commits and releases stay as they are.

## Extend the standby

The standby key `C` ends 36 months after its birth, and only its own card can extend it. About 24 months after the birth, bring that card home once. `status` says when, from 12 months before the end.

1. Plug in the card of `C`. The card of `B` is not needed. Run `ritueel --dir DIR apply --with root-b`, with the name of the card file of `C`.
2. Type the digest characters, then the PIN of the card. Touch the card each time it blinks. Commit the bundle.
3. Publish nothing: others do not need `C` before it takes over. Only if you published `C` before, run `ritueel --dir DIR keys publish --key C`, so that they see its new end.
4. Take the card back to its place.

`C` now ends 36 months after this visit. A visit after the end works too.

## The published card is lost

Lost, broken or stolen: the reason is always `compromised`. The full steps are in [A lost root card](lost-root-card.md#a-persons-main-key). In short:

1. Fetch the `compromised` revocation file of `B`. Run `ritueel --dir DIR revoke B --reason compromised --material FILE`. Type the first eight characters of the fingerprint of `B`. It needs no card. `C` is the published key now.
2. Run `ritueel --dir DIR keys publish`. It sends the end of `B`, and `C`, which took over.
3. Do the edit of the root file that `revoke` prints: take the entry of `B` out, give `C` `role: published` with `replaces` and the same `overlap_until`, or `replaces: none` alone if you had no key before. With `encryption: true`, raise `encryption_generation` in the same edit. Take out each delegation that the steps name as never bound.
4. Add a new day-to-day card and delegations with new names, as in step 7. Then run `ritueel --dir DIR apply` until it says `nothing to apply`. When two cards are plugged in, add `--card-port PORT` with the port of the day card. After a new encryption key is made, compare it as in step 11. The old cards are never written again, and they still read old mail.

## The standby card is lost

1. Fetch the `compromised` revocation file of `C`. Run `ritueel --dir DIR revoke C --reason compromised --material FILE`. `B` stays the published key, and your daily keys stay as they are.
2. Make a new standby, below.

## Make a new standby

Do this after a takeover or after a lost standby. A standby that is not revoked is never replaced alone; [both main keys together](#replace-both-main-keys) can be. The new label is one that no key of this bundle had, here `D`. After a takeover, `C` is the published key and certifies `D`.

1. Add a card file `want/cards/root-c.yaml` for a third root card, as in step 1. Add `- {label: D, role: standby, card: root-c, user_ids: [person@example.org]}` to the root file. It replaces the entry of a revoked standby.
2. Run `ritueel --dir DIR apply` with only the new card plugged in, to adopt it, as in step 2. That is the safest way. With another card connected, add `--card-port PORT`: only the card at that port is asked, and it is refused if it is not the card of the card file. Make any due daily keys first: `apply` plans them before the birth.
3. Plug in the new card and the card of the published key, and no other card. Run `ritueel --dir DIR apply --revocation-dir REV --key-dir KEYS`, with an empty `REV`. Type the passphrase of the new card's sealed file, and touch the new card when it blinks. If you miss this first touch, the run ends, no card is changed and there is nothing to close. Then type the PIN of each card and the passphrase of `A`. Touch a card each time it blinks. Compare the fingerprint and type `yes`.
4. Keep the two new revocation files in two places, as in step 5.

Result: `status` no longer says that a standby is due.

## Replace both main keys

*Built, and tested on simulated cards only. No run on a real card has been made.*

Your published key `B` and its standby `C` can be replaced by a new pair, here `D` (published) and `E` (standby), in the same bundle. `B` certifies both, so people who trust `B` can move to `D`. `B` and `D` are both valid until the day that you choose.

The window of ritueel does this too: choose to replace your GPG key, on cards, and it leads you through the new cards, the touches and the new day-to-day card. It shows the commands that end `B` and `C` once the day is over, the same as under "After the day" below. The steps below are the command line.

Before you start:

- `A` is [ended](#end-the-old-key), if you had an `A`, and `B` is not revoked. ritueel replaces one pair at a time. If `B` is lost or stolen, this is not the way: see [The published card is lost](#the-published-card-is-lost).
- `B` and its daily keys are valid for the whole overlap. If one of them ends before your day, `apply` says so and renews first. An overlap of more than 13 months does not work: choose an earlier day.
- You have two more root cards, and a new day-to-day card. A root card that held `B` or `C` never takes a new main key, and no old card is wiped.
- You have three free USB ports, or a hub. The birth needs the cards of `B`, `D` and `E` plugged in at the same time. The card of `C` stays in its place.

1. Write a card file for each new root card, as in step 1. In `want/roots/openpgp.yaml`, take out the entries of `A` and `C`, and add the new pair. The entry of `B` may stay or go:

   ```yaml
     - {label: D, role: published, card: root-d, replaces: B, overlap_until: "2028-06-30", user_ids: [person@example.org]}
     - {label: E, role: standby, card: root-e, user_ids: [person@example.org]}
   ```

   With `encryption: true`, write an `encryption_generation` that is one higher.
2. Run `ritueel --dir DIR apply` for each new root card, to adopt it, as in step 2.
3. Run `ritueel --dir DIR apply --plan-only`. Result: it says that the two new main keys replace `B`, and counts the touches of each card.
4. Plug in the three cards and no other YubiKey. Run `ritueel --dir DIR apply --revocation-dir REV`, with an empty `REV`. Type the passphrases of the two sealed files, then the PIN of the card of `B`. Then, for each new card, touch it and type its PIN. Touch a card each time it blinks. Compare the two fingerprints and type `yes`. Nothing on the card of `B` is changed.
5. Keep the four new revocation files in two places, as in step 5.
6. Publish `B` and `D` together: run `ritueel --dir DIR keys publish`. It does not send the standby keys `C` and `E`.
7. Make new daily keys and an encryption key under `D`, on the new day-to-day card, as in steps 7 to 11. Your old cards still work until `B` ends. ritueel writes nothing more to them.

During the overlap:

- The keys of a lost old day card are revoked by `B`, on its root card: `ritueel --dir DIR revoke --card CARD --reason compromised`.
- If `D` is lost, revoke it: `E` takes over. If `D` and `E` are both lost, nothing can be made any more. The old key is not taken back; start a new bundle. `B` then ends only with `--reason compromised` and its `compromised` file, on any day: `superseded` is refused, because no key that took its place is left.

After the day:

1. Run `ritueel --dir DIR status`. Result: it says that `B` may retire, or what is missing under `D`.
2. Fetch the `superseded` revocation file of `B`. Run `ritueel --dir DIR revoke B --reason superseded --material FILE`. It asks for no card. Type the first eight characters of the fingerprint of `B`.
3. End `C` the same way, with its own file. It has no work left. You can do this on any day, and nothing forces it.
4. Run `ritueel --dir DIR keys publish`.

**You wrote a day that is too far away?** Write `retire_on` with a day that is over, and `retire_reason`, at the entry of `B` in the root file. Put that entry back if you took it out. Then do step 2.

**`B` is stolen during the overlap?** Do not wait. Use `--reason compromised` with the `compromised` file, on any day.

The `superseded` file carries the date of the birth of `B`. GnuPG then shows every signature of `B` as made by a revoked key. Sequoia still accepts signatures that are newer than a later self-signature of `B`, such as a yearly renewal made ([measured](../research/revocation-made-ahead-2026-12-26.md)). `revoke` says this before you confirm.

Version 0.2.0 cannot read a bundle with such a birth: it refuses the history and changes nothing.

## A day card is lost

Revoke the keys of the lost card, then replace the card. The reason for a lost or stolen card is `compromised`. `superseded` is for a card that stayed safe and is replaced. `CARD` is the name of the card file, or the serial of the card.

1. Choose who revokes. For a card with keys under the published key, plug in the root card of that key and run `ritueel --dir DIR revoke --card CARD --reason compromised`. For an old card with a key under `A`, add `--key-dir KEYS`; no card is needed.
2. Read the plan: the card and its serial, the reason and the subkeys. Type the first eight characters of the plan digest. Then type the PIN of the root card, and touch the card once for each subkey. With `--key-dir`, type the passphrase of the key file instead. Result: a new trust set.
3. Commit. Run `ritueel --dir DIR keys publish`. Until you do, others still accept the lost keys.
4. Make a new card file for the new card, and delegations with names that no earlier delegation had. Take out the delegations that name the lost card. Run `ritueel --dir DIR apply` until it says `nothing to apply`. When two cards are plugged in, add `--card-port PORT` with the port of the day card. The new card gets new keys and the current encryption key. `ritueel` writes nothing more to the lost card.
5. The encryption key is not revoked: whoever has the lost card and its user PIN can read the mail encrypted so far. To make a new one, raise `encryption_generation` in the root file and run `apply` again, as in step 11.

`status` says what is still due, and names the delegations that still name the lost card.

## If something goes wrong

- **A run stopped.** Unplug the cards. Run `ritueel --dir DIR status`, which names the ceremony, then `ritueel --dir DIR close NAME --reason "<why>"`. Then run the same command again: `apply`, or `revoke --card`.
- **A birth stopped.** It is never resumed. After `close`, the next plan of a birth names the keys that the stopped run left on the cards and deletes them when you confirm. Give a folder that holds no revocation file: the same `REV` is accepted if the stopped run left none there. Do not publish anything from the stopped run.
- **`revocation folder holds a revocation file already`.** Give a folder that holds none. A revocation file is never written over.
- **`encryption_generation is 1 ... write 2`.** A takeover needs a new encryption key. Raise the number in the root file.
- **`status` says a key is revoked and lists `critical`.** That stays until daily keys and the encryption key are bound under the published key.
- **A wrong PIN** spends a try and ends the run. Check the PIN before you run again.

## Sources

- The steps: the end-to-end tests of the command on simulated cards, and [record 0008](../decisions/0008-a-persons-own-key.md), rules 19 to 35.

Checked against the repository: 2026-12-27.
