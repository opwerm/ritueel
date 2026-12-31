# End a key

## In short

| | |
|---|---|
| You get | A key that others stop trusting. |
| You need | The stored files that end the key, or a root card. |
| Time | Not measured. |
| Afterwards | Publish the new public files. Until then others still trust the key. |

## Where is this?

| Where | How |
|---|---|
| In the app | "End a key": **Not in this version** |
| One command | `ritueel keys end`: **Not in this version** |
| The command that works | `ritueel revoke` |
| Try it | [With made-up cards](/try/) |

ritueel is early: an unsigned pre-release for Linux, reviewed by nobody outside.

## Revoke now, or retire on a date

| | Revoke | Retire |
|---|---|---|
| When | Now | On the day you chose |
| Why | Lost, stolen or unsafe | The key is safe and replaced |
| State | Built in part | **Not in this version** |

A reason is `compromised` or `superseded`. For a card that is lost, broken or stolen, always say `compromised`.

| What you revoke | State |
|---|---|
| A main key born on a card | Built in part |
| The keys of a day-to-day card | Built in part |
| A certificate root key | Built, simulated cards only <span data-until="next-release">Not in 0.2.0.</span> |
| A main key of your software | **Not in this version** |
| Your old key that you brought along | By hand, with GnuPG |
| An intermediate | **Not in this version** |

<div data-switches></div>

<div data-place="cards">

<div data-way="app">

## In the app

Ending a key as a goal of its own is **Not in this version**. The app can end the keys of a lost or stolen day-to-day card: choose "A card is lost or stolen". It revokes them as compromised, with test keys on test cards only. <span data-until="next-release">Not in 0.2.0.</span> See [A card is lost or stolen](a-lost-card.md).

</div>

<div data-way="cli">

## A main key

This takes no card and no PIN. `mykey` is your key folder. `B` is the label of the key.

1. **Fetch the file** of that key for `compromised`, from one of its two places. Its name starts with `B.revocation.compromised`.

2. **Revoke.** Type the first eight characters of the fingerprint. If `B` was your published key, the standby takes over.

   ```sh
   ritueel --dir mykey revoke B --reason compromised --material FILE
   ```

3. **Publish** the files that the command names.

4. **After the published key is revoked,** make new day-to-day keys on a new card: [the steps](lost-root-card.md#a-persons-main-key).

## A day-to-day card

`day-a` is the name of its card file.

1. **Revoke its keys** with the root card of your published key. Type the first eight characters of the plan, the PIN, and touch once for each key. Say `superseded` only for a card that stayed safe.

   ```sh
   ritueel --dir mykey revoke --card day-a --reason compromised
   ```

2. **For a card under your old key,** add `--key-dir KEYS`. You type the passphrase of the key file. No card is needed.

3. **Publish** the files of the newest folder of `trust/`.

The encryption key is not revoked. Whoever has a lost card and its PIN can read older mail.

## Your old key

ritueel does not revoke the key that you brought along. When you brought it in, ritueel wrote files that revoke it into `KEYS`. Use one only after your new keys work.

```sh
age -d KEYS/A.revocation.superseded.pgp.age | gpg --import
```

Type the passphrase of the key file. Then publish the old public key again. ritueel does not record this.

</div>

## A certificate root key

This takes the lost key off the root list. <span data-until="next-release">Not in 0.2.0.</span> It was tried on simulated cards only. You need the removal file of that key (its name ends in `.removal.jws`) and the other root card with its PIN. `ROOT` is the folder of the root, `A` the label of the key.

```sh
ritueel --dir ROOT revoke A --reason compromised --removal FILE
```

A company root that also has a GPG key for releases needs the revocation file too: add `--material FILE`.

Type the first eight characters that it shows, then the PIN of the other card, and touch once. Then publish the new folder of `trust/`. One root key is left, and a second one cannot be added yet. Intermediates that the revoked key signed are trusted no more.

## Retire on a date

Retiring a key on a date that you choose is **Not in this version**.

</div>

<div data-place="cloud">

## A key in a cloud key service

Ending a key in a cloud key service with ritueel is **Not in this version**. A root in AWS KMS has one key, so no other key can sign the list without it. `revoke` refuses and says what to do by hand.

</div>

<div data-place="file">

## A key in a locked file

For a GPG key that you brought along, see "Your old key" under "On two cards". Ending a root key in a locked file is **Not in this version**.

</div>

## Check that it worked

```sh
ritueel --dir mykey check history
ritueel --dir mykey status
```

`check history` has no finding. `status` names what is still due.

## If it stops

After a stopped `revoke` of a key, run the same command again. It takes what is written already, or writes it. If it says that a set stands, check first that your folder is the newest copy. After a stopped `revoke --card`, close it first with `ritueel --dir mykey close NAME --reason "why"`.

| What you see | Help |
|---|---|
| The file is not the right one. | [revocation-file](../help.md#revocation-file) |
| Nothing was found on the card. | [revoke-finds-nothing](../help.md#revoke-finds-nothing) |
| Wrong PIN. | [pin-wrong](../help.md#pin-wrong) |
| A plan is open. | [plan-open](../help.md#plan-open) |
| ritueel cannot do this for the key. | [not-built](../help.md#not-built) |

## Sources

- Tried with test keys only, on YubiKeys with firmware 5.8.0 and an arm64 Linux board: the revocation of a main key with its takeover, on 2026-12-27 ([rehearsals](../research/rehearsals-on-real-cards-2026-12-27.md)).
- Simulated cards only: the revocation of a certificate root key, and the app.
- Not tried: a real key, publishing, another card model, ending an old key by hand.
- The forms of `revoke`: [Commands](../reference/cli.md#revoke-for-a-persons-key) and [for a company's root key](../reference/cli.md#revoke-for-a-companys-root-key).
- The rules: records [0007](../decisions/0007-changing-and-losing-a-root.md) and [0019](../decisions/0019-a-gpg-key-and-a-certificate-root-are-two-ways.md).

Checked against the repository: 2026-12-31.
