# Add a day-to-day card

## In short

| | |
|---|---|
| You get | One more day-to-day card, with signing, login and mail keys. |
| You need | A new card. With main keys on cards, the root card of your published key. |
| Time | Not measured with a person. |
| Afterwards | Publish your public key again. |

Your other cards stay as they are. A certificate root has no day-to-day cards.

## Where is this?

| Where | How |
|---|---|
| In the app <span data-until="next-release">Not in 0.2.0.</span> | "Add a day-to-day card" |
| One command | `ritueel keys add` <span data-until="next-release">Not in 0.2.0.</span> |
| Try it | [With made-up cards](/try/) |

The app and `ritueel keys add` take test keys on test cards only. They are tried on simulated cards only.

<div data-switches></div>

<div data-way="app">

## In the app <span data-until="next-release">Not in 0.2.0.</span>

<!-- picture: walk-changes 21-add-plan | The plan for one more card. -->

**What to prepare:**

- A new card, with the PIN that it came with. You choose its own PIN in the app.
- The root card of your published key and its PIN.
- Your passphrase for ritueel.

The app works on keys that you made in the app or with `ritueel keys make gpg`, with the main keys on root cards.

**What happens:**

1. Choose "Add a day-to-day card", then "A day-to-day card". With several keys you first say which one.
2. Read "This is what we will do." and press "Start".
3. Put in the new card. Choose its PIN and press "This card is new: set the PIN".
4. Say yes to each plan. Type the PINs and touch the card when asked.
5. If your key has a mail key, the app puts it on the new card.

<!-- picture: walk-changes 22-add-keys | The new card gets its keys. -->

**Afterwards:** put the root card back in its place. Publish your public key yourself; the app does not do that. Put the new login key on each server.

**When it stops:** the app says what stays as it is. Start the goal again, and it goes on.

</div>

<div data-way="cli">

## With one command <span data-until="next-release">Not in 0.2.0.</span>

```sh
ritueel keys add
```

It does the same as the app, at a terminal, one question at a time. It takes no `--dir`: it uses your list of keys. Give it a new card with the PIN that it came with.

It shows the plan. Press Enter to start, or type `stop`. Before each step that signs, type the first eight characters of the plan's digest. After a stop, run `ritueel keys add` again.

## On the command line, step by step

First [prepare the new card](prepare-your-cards.md): set its own user PIN. `mykey` is your key folder, made as in [Make your GPG key](make-a-gpg-key.md). Use names that no key of this folder had before. Here the new card is `day-b`.

1. **Write the card file.** The serial number is the one that `ykman list` prints.

   ```yaml
   # mykey/want/cards/day-b.yaml
   version: 1
   serial: "00000003"
   kind: day-to-day
   applications: [openpgp]
   ```

2. **Write two keys.** One signs and one logs in. The second file, `auth-b.yaml`, has `capability: authenticate`.

   ```yaml
   # mykey/want/delegations/sign-b.yaml
   version: 1
   type: openpgp-subkey
   root: openpgp
   capability: sign
   card: day-b
   touch: on
   ```

3. **Set up the card.** Choose a passphrase for its sealed file. Give its Admin PIN, or press Enter for the factory one.

   ```sh
   ritueel --dir mykey apply
   ```

4. **Make its keys.** Use the line for your main key.

   | Your main key | Plug in | Command |
   |---|---|---|
   | On cards | New card and published root card | `apply --card-port PORT` |
   | In a locked file | New card only | `apply --key-dir KEYS` |

   ```sh
   ritueel --dir mykey apply --card-port PORT
   ```

   ```sh
   ritueel --dir mykey apply --key-dir KEYS
   ```

   With two cards plugged in, `apply` lists the USB ports. Give the port of the new card.

5. **Load the mail key,** if your key has one. Plug in the new card only. Type the passphrase of the mail key backup.

   ```sh
   ritueel --dir mykey apply
   ```

6. **Publish** your key again: [Publish your key](publish-your-key.md).

## Check that it worked

```sh
ritueel --dir mykey check history
ritueel --dir mykey status
```

`check history` has no finding. `status` shows the new keys and nothing to apply. Then save your key folder again.

</div>

## If it stops

Publish nothing from a stopped run. In the app or with `ritueel keys add`, start the goal again. After a stopped `apply`, close it, then run the same step again.

```sh
ritueel --dir mykey status
ritueel --dir mykey close NAME --reason "why"
```

| What you see | Help |
|---|---|
| The touch came too late. | [touch-late](../help.md#touch-late) |
| Wrong PIN. | [pin-wrong](../help.md#pin-wrong) |
| A key is on the card already. | [card-not-empty](../help.md#card-not-empty) |
| The card name was used before. | [card-not-for-this](../help.md#card-not-for-this) |
| A plan is open. | [plan-open](../help.md#plan-open) |

## Sources

- Tested with test keys only, on YubiKeys with firmware 5.8.0 and an arm64 Linux board, on 2026-12-27: day-to-day keys on a card, with `apply` ([rehearsals](../research/rehearsals-on-real-cards-2026-12-27.md)).
- Simulated cards only: the app and `ritueel keys add`.
- Not tried on a real card as its own run: a further card beside one that is in use. Not tried: another card model.
- The rules: record [0008](../decisions/0008-a-persons-own-key.md) (rules 9, 10, 18 and 27).

Checked against the repository: 2026-12-31.
