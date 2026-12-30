# End a key

## In short

| | |
|---|---|
| You get | A key that others stop trusting. |
| You need | The stored file that ends the key, or a root card. |
| Time | Not measured. |
| Afterwards | Publish the new public files. Until then others still trust the key. |

## Where is this?

| Where | How |
|---|---|
| In the app <b data-until="app">Not built</b> | "End the old key" |
| One command <b data-until="goal-commands">Not built</b> | `ritueel keys end` |
| Try it | [With made-up cards](/try/) |

ritueel is early: an unsigned pre-release for Linux, reviewed by nobody outside.

## Revoke now, or retire on a date

| | Revoke | Retire |
|---|---|---|
| When | Now | On the day you chose |
| Why | Lost, stolen or unsafe | The key is safe and replaced |
| State | Built in part | <b data-until="retire-key">Not built</b> |

A reason is `compromised` or `superseded`. For a card that is lost, broken or stolen, always say `compromised`.

| What you revoke | State |
|---|---|
| A main key born on a card | Built in part |
| The keys of a day-to-day card | Built in part |
| A certificate root key | <b data-until="company-revoke">Not built</b> |
| Your old key that you brought along | By hand, with GnuPG |
| An intermediate | **Not built** |

<div data-switches></div>

<div data-place="cards">

<div data-way="app">

## In the app <b data-until="app">Not built</b>

<!-- picture: walk-changes 64-end-plan | What ends, before you say yes. -->

**What to prepare:** the stored file that ends the key, or the root card and its PIN.

**What happens:** the app shows what stops being valid. You say yes.

**Afterwards:** publish the new public files.

**When it stops:** the app says whether anything was written, and what to do.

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

Revoking a root key of your certificate root is <b data-until="company-revoke">Not built</b>. Keep its two stored files: they are what will end it.

## Retire on a date <b data-until="retire-key">Not built</b>

You name the day on which the old key ends. ritueel will not end it while something still depends on it. A day alone ends nothing today.

</div>

<div data-place="cloud">

## A key in a cloud key service

Ending a key in a cloud key service with ritueel is **Not built**.

</div>

<div data-place="file">

## A key in a locked file

For a GPG key that you brought along, see "Your old key" under "On two cards". Ending a root key in a locked file is **Not built**.

</div>

## Check that it worked

```sh
ritueel --dir mykey check history
ritueel --dir mykey status
```

`check history` has no finding. `status` names what is still due.

## If it stops

Run the same `revoke` command again. It takes what is written already, or writes it. If it says that a set stands, check first that your folder is the newest copy.

| What you see | Help |
|---|---|
| The file is not the right one. | [revocation-file](../help.md#revocation-file) |
| Nothing was found on the card. | [revoke-finds-nothing](../help.md#revoke-finds-nothing) |
| Wrong PIN. | [pin-wrong](../help.md#pin-wrong) |
| A plan is open. | [plan-open](../help.md#plan-open) |
| ritueel cannot do this for the key. | [not-built](../help.md#not-built) |

## Sources

- Tried with test keys only, on YubiKeys with firmware 5.8.0 and an arm64 Linux board: the revocation of a main key with its takeover, on 2026-12-27 ([rehearsals](../research/rehearsals-on-real-cards-2026-12-27.md)).
- Not tried: a real key, publishing, another card model, ending an old key by hand.
- The forms of `revoke`: [Commands](../reference/cli.md#revoke-for-a-persons-key).
- The rules: records [0007](../decisions/0007-changing-and-losing-a-root.md) and [0019](../decisions/0019-a-gpg-key-and-a-certificate-root-are-two-ways.md).

Checked against the repository: 2026-12-30.
