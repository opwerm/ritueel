# Make your GPG key

## In short

| | |
|---|---|
| You get | Two main keys on two root cards, and day-to-day keys on your cards. |
| You need | Two root cards, one day-to-day card or more. |
| Time | Not measured with a person. Set an evening aside. |
| Afterwards | Publish your public key. Others need it. |

## Where is this?

| Where | How |
|---|---|
| In the app, `ritueel app` | "Make my GPG key" <span data-until="next-release">Not in 0.2.0.</span> |
| One command | `ritueel keys make gpg` <span data-until="next-release">Not in 0.2.0.</span> |
| Try it | [With made-up cards](/try/) |

ritueel is early: an unsigned pre-release for Linux, reviewed by nobody outside. Practise on spare cards first. The app and `ritueel keys make gpg` make **test keys on test cards only**. For a key that you will use, take the `apply` steps under "Command line".

<div data-switches></div>

<div data-place="cards file">

<!-- include: prepare-your-cards.md -->
[Prepare your cards](prepare-your-cards.md)
<!-- /include -->

## With or without an old GPG key

| You have | What happens | State |
|---|---|---|
| An old GPG key | It signs for the new keys, so others can follow. | In 0.2.0 on the command line |
| No GPG key | Two new main keys are born on your cards. | Not in 0.2.0. Tried on simulated cards only. |

With no GPG key, run `ritueel new --template personal --no-earlier-key mykey` and skip everything about an old key: [main keys on cards, with no key before](main-keys-on-cards.md) has the steps<span data-until="next-release">. It is not in 0.2.0</span>. Choose it only when no key of yours is known to others: an old key cannot be taken in later.

The command line part of this page is for a person with an old key. The old key must be RSA 4096, Ed25519 or P-384, and its secret must be in your own GPG, not on a card.

<div data-way="app">

## In the app

<span data-until="next-release">Not in 0.2.0.</span> Tried on simulated cards only. You need Linux with Chrome or Chromium.

```sh
ritueel app
```

<!-- picture: try-walk 02-result | What you will have, before anything starts. -->

**What to prepare**

- Two new root cards, and one to three new day-to-day cards.
- With an old key: the key exported to a file, and its passphrase. The app cannot take a key out of GPG itself.
- A test name. The name on your old key, or the name that you type, must end with `(TEST ONLY)`.
- One new passphrase of 15 characters or more. With an old key, a second one for the locked file of that key.
- Two places for the files that can end a key, for example two USB sticks.

**What happens:** the app shows "This is what you will have", then "This is what we will do". You press "Start".

1. Open your old key, or press "I have no GPG key yet".
2. Choose one passphrase, and two places for files.
3. With an old key, say yes to the plan that takes it in.
4. Make the two root cards ready, then make the two main keys.
5. Save the files that can end a key in the second place.
6. Make each day-to-day card, and its key for mail.
7. Put the root cards away.

<!-- picture: try-walk 20-main-touch | A card waits for your touch. -->

**Afterwards:** publish your public key, put the root cards in two places, and finish what the app lists as left. "Save a calendar file" puts the dates in your folder Documents.

**When it stops:** the app says what is wrong and what to do. You can go on later, at the same step.

</div>

<div data-way="cli">

## One question at a time

<span data-until="next-release">Not in 0.2.0.</span> `ritueel keys make gpg` asks the same things as the app, in the terminal. It makes test keys on test cards only, and takes no `--dir`. At the end it prints the `apply` commands that do the same. It was tried on simulated cards only.

## Bring your old key in

Use a computer that is offline, if you can. `mykey` is your key folder, a new one. `KEYS` and `REV` are two empty folders outside it.

1. **Make the key folder.** You get starter files. No key and no card is touched.

   ```sh
   ritueel new --template personal mykey
   ```

2. **Say who you are.** In `mykey/ritueel.yaml`, write your name and address. In `mykey/want/roots/openpgp.yaml`, write the fingerprint of your old key. `valid_until` is the new end, at most 36 months ahead.

   ```sh
   gpg --list-secret-keys --fingerprint
   ```

3. **Export the old key.** Your key stays in your GPG too.

   ```sh
   gpg --export-secret-keys --armor FINGERPRINT > export.asc
   ```

4. **Run it.** You see the plan. Type its first eight characters, the old passphrase, then a new passphrase for the key file, twice.

   ```sh
   ritueel --dir mykey apply --import export.asc --key-dir KEYS
   ```

5. **Copy `KEYS` to a second place.** Then check the copy. `apply` prints this line with its values. You see that the copy passed.

   ```sh
   ritueel check restore --key-dir COPY --expect-last DIGEST --accept-not-run 3 --dir mykey
   ```

Delete `export.asc` when the check passed.

</div>

</div>

<div data-place="cards">

<div data-way="cli">

## Make the main keys on two cards

`B` is the key that you publish. `C` is its standby. Your old key is `A`.

1. **Write the wanted files.** In `ritueel.yaml`, add `piv` to `policy.stores`. Add a file for each root card:

   ```yaml
   # mykey/want/cards/root-a.yaml (and root-b.yaml)
   version: 1
   serial: "00000001"
   kind: root
   applications: [piv]
   ```

   Add two keys in `want/roots/openpgp.yaml`. Until `overlap_until` your old and new keys both count.

   ```yaml
     - {label: B, role: published, card: root-a, replaces: A, overlap_until: "2027-06-30", user_ids: [person@example.org]}
     - {label: C, role: standby, card: root-b, user_ids: [person@example.org]}
   ```

2. **Take over each card.** Plug in the card that the plan names. Choose a passphrase for its sealed file. Press Enter for the factory PUK and management key. Touch once. Run it again for the second card.

   ```sh
   ritueel --dir mykey apply
   ```

3. **Read the plan.** You see that two new main keys are made, and how many touches.

   ```sh
   ritueel --dir mykey apply --plan-only
   ```

4. **Make the two keys.** Plug in both root cards and no other. Touch a card each time it blinks. Compare the two fingerprints on a second device, then type `yes`.

   ```sh
   ritueel --dir mykey apply --key-dir KEYS --revocation-dir REV
   ```

5. **Keep the files of `REV`.** They end a key. Copy them to two places, apart from the cards. Check the copies against the digests that `apply` printed. Do not import them into GPG.

   ```sh
   sha256sum REV/*
   ```

## Add your day-to-day cards

Do this for each card, with its own names.

1. **Write the wanted files:** one card file, and two keys.

   ```yaml
   # mykey/want/cards/day-a.yaml
   version: 1
   serial: "00000002"
   kind: day-to-day
   applications: [openpgp]
   ```

   ```yaml
   # mykey/want/delegations/sign-a.yaml (auth-a.yaml: capability: authenticate)
   version: 1
   type: openpgp-subkey
   root: openpgp
   capability: sign
   card: day-a
   touch: on
   ```

2. **Set up the card.** Choose a passphrase for its sealed file. Give its Admin PIN, or press Enter for the factory one.

   ```sh
   ritueel --dir mykey apply
   ```

3. **Make its keys.** Plug in the day-to-day card and the root card of `B`. ritueel lists the USB ports. Give the one of the day-to-day card.

   ```sh
   ritueel --dir mykey apply --card-port PORT
   ```

4. **Make the mail key,** once, after all cards have keys. Type the PIN of the root card and a new passphrase for its backup.

   ```sh
   ritueel --dir mykey apply
   ```

5. **Load it,** one card at a time. Run `apply` with each card plugged in. Type the passphrase of the backup.

   ```sh
   ritueel --dir mykey apply
   ```

</div>

</div>

<div data-place="file">

## A main key in a locked file

A main key in a locked file is built only for a key that you bring along. It can be copied without a trace. A new main key in a file is **Not in this version**.

Under such a key ritueel does not renew the day-to-day keys, and warns of no end of theirs. Write the dates down.

<div data-way="app">

A main key in a locked file in the app, or in `ritueel keys make gpg`, is **Not in this version**. Use the command line.

</div>

<div data-way="cli">

## Day-to-day cards under a key in a file

Bring your old key in first (above). Then:

1. **Write the card file and the two keys** for each day-to-day card, as for cards. The card file has `applications: [openpgp]`.

2. **Set up the card,** with a passphrase for its sealed file.

   ```sh
   ritueel --dir mykey apply
   ```

3. **Make its keys.** Type the passphrase of the key file and the user PIN. Touch the card.

   ```sh
   ritueel --dir mykey apply --key-dir KEYS
   ```

4. **Make the mail key once,** then load each card.

   ```sh
   ritueel --dir mykey apply --key-dir KEYS
   ritueel --dir mykey apply
   ```

</div>

</div>

<div data-place="cloud">

## In a cloud key service

A main GPG key in a cloud key service is **Not in this version**. An old key cannot be brought there either.

</div>

<div data-place="cards file">

## Your passphrases

| Where you work | Passphrases | State |
|---|---|---|
| Command line, `apply` | One for the key file, one for each card's sealed file, one for the mail key backup. | In 0.2.0 |
| App and `keys make gpg` | One for all sealed files of one owner. An old key file has its own. | <span data-until="next-release">Not in 0.2.0.</span> |

Use 15 characters or more. Write them down apart from the key folder. Keep a passphrase and the root cards in different places: both together can set a new PIN.

## Where the three things go

| Thing | Where | Why |
|---|---|---|
| Root card of `B` | Place one | You publish this key. |
| Root card of `C` | Place two | One loss must not take both. |
| The backup: `KEYS`, the files of `REV`, the key folder | Apart from both cards | It restores and ends keys. |

The day-to-day cards stay with you. With a key in a file there are no root cards: keep two copies of `KEYS` in two places.

## Publish

Others can check your new keys only after this. ritueel sends nothing by itself.

<div data-way="app">

Publishing from the app is **Not in this version**. Use the command line.

</div>

<div data-way="cli">

`ritueel keys publish` shows what each key server has, sends your public key after one typed `yes`, and reads it back<span data-until="next-release">. It is not in 0.2.0</span>. It was tried against a test server only: no real server was asked yet.

```sh
ritueel --dir mykey keys publish
```

Or do it by hand. The public key is the `.asc` file in the newest folder of `trust/`.

```sh
gpg --import mykey/trust/FOLDER/FINGERPRINT.asc
gpg --armor --export FINGERPRINT > public.asc
```

Put `public.asc` where your old key is: your website, your code host, your key server.

</div>

## Check that it worked

```sh
ritueel --dir mykey check history
ritueel --dir mykey status
```

`check history` has no finding. `status` shows what is due, and when to renew. Then write the date down: [Renew for a year](renew.md).

</div>

## If it stops

Do not publish anything from a stopped run. Unplug the cards. Then ask what is open, close it, and run the same step again.

```sh
ritueel --dir mykey status
ritueel --dir mykey close NAME --reason "why"
```

| What you see | Help |
|---|---|
| The touch came too late. | [touch-late](../help.md#touch-late) |
| A card was unplugged. | [card-unplugged](../help.md#card-unplugged) |
| Wrong PIN. | [pin-wrong](../help.md#pin-wrong) |
| A plan is open. | [plan-open](../help.md#plan-open) |
| A file or key is in the way. | [card-not-empty](../help.md#card-not-empty) |

## Sources

- Tested with test keys only, on YubiKeys with firmware 5.8.0 and an arm64 Linux board: two main keys on cards, day-to-day keys and revocation, on 2026-12-27 ([rehearsals](../research/rehearsals-on-real-cards-2026-12-27.md)).
- Adding a signing key to a brought-along key, and the mail key load: a spare card, 2026-12-25 ([the card](../research/yubikey-openpgp-touch-and-x25519-load-2026-12-25.md), [the mail key](../research/encryption-key-on-a-card-2026-12-25.md)).
- The app, `ritueel keys make gpg` and a first key with no old one: tried on simulated cards only.
- Not tried: a real key, publishing to a real server, another card model.
- The rules: records [0008](../decisions/0008-a-persons-own-key.md), [0019](../decisions/0019-a-gpg-key-and-a-certificate-root-are-two-ways.md), [0026](../decisions/0026-one-passphrase-for-the-sealed-files-of-an-owner.md), [0027](../decisions/0027-a-first-gpg-key-starts-on-cards.md).

Checked against the repository: 2026-12-31.
