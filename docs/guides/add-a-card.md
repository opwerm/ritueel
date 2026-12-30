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
| In the app <b data-until="app">Not built</b> | "Add a day-to-day card" |
| One command <b data-until="goal-commands">Not built</b> | `ritueel keys add` |
| Try it | [With made-up cards](/try/) |

First [prepare the new card](prepare-your-cards.md): set its own user PIN. `mykey` is your key folder, made as in [Make your GPG key](make-a-gpg-key.md).

<div data-switches></div>

<div data-way="app">

## In the app <b data-until="app">Not built</b>

<!-- picture: walk-changes 21-add-plan | The plan for one more card. -->

**What to prepare:** the new card and a PIN for it. The root card of your published key and its PIN. Your passphrase.

**What happens:** the app shows the plan. You say yes, and it asks for one card at a time.

<!-- picture: walk-changes 22-add-keys | The new card gets its keys. -->

**Afterwards:** publish your public key. Put the new login key on each server. Take the root card back to its place.

**When it stops:** the app says what is unchanged and what to do. You can go on later.

</div>

<div data-way="cli">

## On the command line

Use names that no key of this folder had before. Here the new card is `day-b`.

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

Publish nothing from a stopped run. Close it, then run the same step again.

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

- Tested with test keys only, on YubiKeys with firmware 5.8.0 and an arm64 Linux board, on 2026-12-27: day-to-day keys on a card ([rehearsals](../research/rehearsals-on-real-cards-2026-12-27.md)).
- Not tried on a real card as its own run: a further card beside one that is in use. Not tried: another card model.
- The rules: record [0008](../decisions/0008-a-persons-own-key.md) (rules 9, 10, 18 and 27).

Checked against the repository: 2026-12-30.
