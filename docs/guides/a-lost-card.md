# A card is lost or stolen

## In short

| | |
|---|---|
| You get | The keys of the card are ended. A new card takes its place. |
| You need | The files or cards in the table below. |
| Time | Not measured with a person. Start now. |
| Afterwards | Publish. Others learn it only then. |

A lost card always counts as **compromised**, also when you think that it is safe. This cannot be taken back.

A card blocks after a few wrong PINs. Until you publish, whoever has the card and its PIN can still sign for you.

| The lost card | What you need | State |
|---|---|---|
| Day-to-day card | The root card of your published key | Built |
| Root card of a GPG key | The revocation file of its key | Built |
| Root card of a certificate root | Two stored files and the other root card | <b data-until="root-revoke">Not built</b> |

A card can hold keys of several kinds and owners. Do each of the sections below that applies, in each key folder.

## Where is this?

| Where | How |
|---|---|
| In the app <b data-until="app">Not built</b> | "A card is lost or stolen" |
| One command <b data-until="goal-commands">Not built</b> | `ritueel cards lost` |
| Try it | [With made-up cards](/try/) |

<div data-switches></div>

<div data-way="app">

## In the app <b data-until="app">Not built</b>

<!-- picture: walk-changes 10-lost-day-plan | The plan for a lost day-to-day card. -->

**What to prepare:** what the table above says, and a new card. A new card can also follow later.

**What happens:** you choose the lost card once. The app lists every key on it, for every owner. You say yes for each key.

<!-- picture: walk-changes 33-shared-plan | One card with keys of two owners. -->

**Afterwards:** publish. Take the old login key off each server.

**When it stops:** the app says what is ended already and what is left.

</div>

<div data-way="cli">

## On the command line

The sections below give the commands. `mykey` is your key folder. First close a plan that stopped, if there is one.

```sh
ritueel --dir mykey status
ritueel --dir mykey close NAME --reason "why"
```

</div>

## A day-to-day card

<div data-way="cli">

`CARD` is the name of its card file, or its serial number.

1. **End its keys.** Plug in the root card of your published key. Type the eight characters of the plan and the PIN. Touch once for each key.

   ```sh
   ritueel --dir mykey revoke --card CARD --reason compromised
   ```

   A main key in a locked file needs no root card. Give its folder, and type the passphrase of the key file.

   ```sh
   ritueel --dir mykey revoke --card CARD --reason compromised --key-dir KEYS
   ```

2. **Publish** your key: [Publish your key](publish-your-key.md).
3. **Add a new card** with new names: [Add a day-to-day card](add-a-card.md). Take out the files in `want/delegations` that name the lost card.

</div>

The mail key is not ended. Whoever has the card and its PIN can read the mail that was encrypted so far.

For a new mail key, raise `encryption_generation` in `mykey/want/roots/openpgp.yaml`. Then run `apply` again, until it has nothing left.

## A root card of a GPG key

Which key was on the card?

| It held | What happens | Day-to-day cards |
|---|---|---|
| The published key | The standby becomes the published key. | New cards for all |
| The standby | The published key stays. | No change |

<div data-way="cli">

1. **Fetch the revocation file.** Take the `compromised` one, made at the birth of that key.
2. **End the key.** `KEY` is its label, such as `B`. No card and no PIN. Type the first eight characters of its fingerprint.

   ```sh
   ritueel --dir mykey revoke KEY --reason compromised --material FILE
   ```

3. **Publish** the `.asc` files that `revoke` names.

</div>

### If the published key was lost

<div data-way="cli">

1. **Edit the root file** as `revoke` prints it. Take out the lost key. Give the standby `role: published`. Raise `encryption_generation` if you have a mail key.
2. **Make new day-to-day cards,** with new card names and new key names. Old cards are never written again, and still read old mail.

   ```sh
   ritueel --dir mykey apply
   ```

   Repeat it until it says `nothing to apply`. With two cards plugged in, add `--card-port PORT`, the port of the day-to-day card.

</div>

Until the new cards are done, nothing signs or decrypts under the new published key.

<div data-way="cli">

### Make a new standby

Do this after either loss, with a new root card. Give it a label that no key had, such as `D`.

1. **Write the wanted files.** A card file `want/cards/root-c.yaml`, of kind `root`. In the root file, `- {label: D, role: standby, card: root-c, user_ids: [person@example.org]}`.
2. **Take over the new card,** with only that card plugged in.

   ```sh
   ritueel --dir mykey apply
   ```

3. **Make the standby.** Plug in the new card and the card of the published key. `REV` is an empty folder.

   ```sh
   ritueel --dir mykey apply --revocation-dir REV --key-dir KEYS
   ```

4. **Keep the two new files of `REV`** in two places, apart from the cards.

</div>

## A root card of a certificate root

<b data-until="root-revoke">Not built</b> in the release. It is tried on simulated cards only.

<div data-way="cli">

`ROOT` is the folder of the certificate root. `A` is the label of the lost key.

1. **Fetch two files** of that key, stored at its birth: the `compromised` revocation file and the `.removal.jws` file.
2. **Take the key off the root list.** Plug in the other root card. Type the first eight characters that it shows, then the PIN. Touch once.

   ```sh
   ritueel --dir ROOT revoke A --reason compromised --material FILE --removal FILE
   ```

3. **Publish** the new folder of `trust/`: `ca-bundle.pem`, `root-list.json`, `root-list.jws` and `keyring.gpg`.
4. **Publish the revocation of the GPG half** yourself. ritueel does not do that.
5. **Give new pins** to machines that have only the pins.

</div>

One root key is left. A second one cannot be added yet. `status` shows the finding `root-set`.

**Both cards lost:** no key can sign. The command writes nothing and says what is left to do by hand.

## Check that it worked

<div data-way="app">

The app shows the lost card as ended, and what is still to do.

</div>

<div data-way="cli">

```sh
ritueel --dir mykey check history
ritueel --dir mykey status
```

`status` shows the lost key or card as ended, and what is still to do.

</div>

## If it stops

After a stopped `revoke` of a key, run the same command again. After a stopped `revoke --card` or `apply`, close it first.

| What you see | Help |
|---|---|
| The revocation file is not the right one. | [revocation-file](../help.md#revocation-file) |
| Nothing to revoke on that card. | [revoke-finds-nothing](../help.md#revoke-finds-nothing) |
| The touch came too late. | [touch-late](../help.md#touch-late) |
| Wrong PIN. | [pin-wrong](../help.md#pin-wrong) |
| A plan is open. | [plan-open](../help.md#plan-open) |

## Sources

- Tested with test keys only, on YubiKeys with firmware 5.8.0 and an arm64 Linux board, on 2026-12-27: a published key lost, the standby taking over, a new standby, and a day-to-day card lost ([rehearsals](../research/rehearsals-on-real-cards-2026-12-27.md)).
- Simulated cards only: a lost root card of a certificate root.
- Not tried: a lost standby card, a key in a locked file, another card model, publishing.
- The rules: records [0007](../decisions/0007-changing-and-losing-a-root.md) (rules 11 to 13), [0008](../decisions/0008-a-persons-own-key.md) (rules 14 and 19 to 35), [0020](../decisions/0020-a-list-of-owners-and-cards-in-the-persons-own-folder.md) (rule 15).

Checked against the repository: 2026-12-30.
