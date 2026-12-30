# Replace a key

## In short

| | |
|---|---|
| You get | A new main key or root key, with the old one still valid for a time. |
| You need | The new place for the key, and the old key once more. |
| Time | Not measured. |
| Afterwards | Others must learn the new key before the old one ends. |

No key is copied. A new key is made in the new place, in the same kind of place or in another.

## Where is this?

| Where | How |
|---|---|
| In the app <b data-until="app">Not built</b> | "Replace a key" |
| One command <b data-until="goal-commands">Not built</b> | `ritueel keys replace` |
| Try it | [With made-up cards](/try/) |

ritueel is early: an unsigned pre-release for Linux, reviewed by nobody outside. Practise on spare cards first.

| What you replace | On cards |
|---|---|
| A GPG key that you brought along | Built in part, tried with test keys |
| The standby main key | Built in part, after a loss only |
| A day-to-day card | Built in part, with `revoke` |
| A main key that was born on cards, by choice | **Not built** |
| A certificate root key | <b data-until="replace-root">Not built</b> |

Lost or stolen is another case: [End a key](end-a-key.md).

## How every replacement goes

1. A new key is made in its new place.
2. The old key vouches for it.
3. Both are valid for a time. You choose the last day.
4. The old key is ended. See [End a key](end-a-key.md).

<div data-switches></div>

<div data-place="cards">

Use new cards. The old cards keep their keys and are never erased.

## Your GPG key

<div data-way="app">

## In the app <b data-until="app">Not built</b>

<!-- picture: walk-changes 50-new-cards-result | What you will have after a replacement. -->

**What to prepare:** new cards and their PINs, the old key, and the last day of the old key. Two places for the new files that can end a key.

**What happens:** the app shows the result, then the plan. You say yes, and it asks for one card at a time.

**Afterwards:** publish your public key again. Both keys are valid until you end the old one.

**When it stops:** the old key still works. The app says how to go on.

</div>

<div data-way="cli">

## On the command line

**From your old key to two keys on cards.** Follow [Make your GPG key](make-a-gpg-key.md). There `replaces` names the old key, and `overlap_until` is the day until which both count.

**Your day-to-day keys** are made new, on new day-to-day cards, under the new main key. The old cards still read your old mail.

**A day-to-day card that you replace by choice:** end its keys with the reason `superseded` ([End a key](end-a-key.md)). Then add a new card with names that no card had.

**A new standby** after a loss: the steps are in [Make a new standby](main-keys-on-cards.md#make-a-new-standby). A standby that is not revoked cannot be replaced.

</div>

## Your certificate root

Replacing a root key is <b data-until="replace-root">Not built</b>. No command adds a root key, and none ends one. Plan for it early:

- Each service sends a new request over its same key.
- Every machine that trusts the old root needs the new root certificate before the old root ends.
- ritueel cannot see which machines those are.

</div>

<div data-place="cloud">

## To a cloud key service

A new main key or root key in a cloud key service is **Not built**.

</div>

<div data-place="file">

## To a locked file

A new main key or root key in a locked file is **Not built**. It waits for a key store that locks its file.

</div>

## Check that it worked

```sh
ritueel --dir mykey check history
ritueel --dir mykey status
```

`check history` has no finding. `status` shows the new key.

## If it stops

A birth is never resumed. Publish nothing from it. Close it, then run the step again.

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

## Sources

- Tried with test keys only, on YubiKeys with firmware 5.8.0 and an arm64 Linux board: two main keys under an old key, and a new standby, on 2026-12-27 ([rehearsals](../research/rehearsals-on-real-cards-2026-12-27.md)).
- Not tried: a real key, another card model.
- The rules: records [0007](../decisions/0007-changing-and-losing-a-root.md) and [0019](../decisions/0019-a-gpg-key-and-a-certificate-root-are-two-ways.md).

Checked against the repository: 2026-12-30.
