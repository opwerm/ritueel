# Renew for a year

## In short

| | |
|---|---|
| You get | The same keys, good for another year. |
| You need | One root card and its PIN. |
| Time | Not measured with a person. |
| Afterwards | Publish the new public files. |

No key is made and none is replaced.

## Where is this?

| Where | How |
|---|---|
| In the app <b data-until="app">Not built</b> | "Renew for a year" |
| One command <b data-until="goal-commands">Not built</b> | `ritueel keys renew` |
| Try it | [With made-up cards](/try/): it shows the plan only |

| Where your main keys live | Renewal |
|---|---|
| On two cards | Built, proven with test keys only |
| In a locked file | **Not built** |
| In a cloud key service | **Not built** |

## When

`ritueel status` says from 4 months before an end that a renewal is due. It warns 60, 30 and 14 days before. It speaks only when you run it.

## The calendar file

ritueel will write one calendar file with all your dates. It names no card and no address. It comes from the app ("Save a calendar file") and from `ritueel files`. <b data-until="app">Not built</b>

<!-- picture: try-walk 42-left | What is left to do, with the calendar file. -->

Until then, put these dates in your own calendar:

| Date | Put in |
|---|---|
| 4 months before an end | "Renew keys" |
| 24 months after the standby key was made | "Bring the standby card home" |

<div data-switches></div>

## Your GPG key

This renews your day-to-day keys, your mail key and, when needed, your main key.

<div data-way="app">

**In the app** <b data-until="app">Not built</b>

<!-- picture: walk-changes 02-renew-plan | The plan of a renewal. -->

**What to prepare:** the root card of the key that you publish, and its PIN. Your passphrase.

**What happens:** the app shows what ends soon, then the plan. You say yes and touch the card.

**Afterwards:** publish your public key again, and take the root card back to its place.

**When it stops:** what was not signed still has its old end date. The app says how to go on.

</div>

<div data-way="cli">

**On the command line**

1. **See what is due.** You see each key and its end.

   ```sh
   ritueel --dir mykey status
   ```

2. **Read the plan.** You see what is signed, and with which card.

   ```sh
   ritueel --dir mykey apply --plan-only
   ```

3. **Renew.** Plug in the root card of your published key. Type the digest characters and the PIN. Touch each time.

   ```sh
   ritueel --dir mykey apply
   ```

4. **Publish** the `.asc` file from the newest folder of `trust/`, where your key is now. Then save your key folder again.

**The standby key** lasts 36 months, and only its own card can extend it. About 24 months after it was made:

```sh
ritueel --dir mykey apply --with root-b
```

`root-b` is the card file of the standby card.

</div>

## Your certificate root

This signs the root certificate and its root list again. One card does it, and the two cards take turns.

<div data-way="app">

**In the app** <b data-until="app">Not built</b>

<!-- picture: walk-changes 41-key-root | The page of a certificate root. -->

**What to prepare:** the card that the app names, and its PIN.

**What happens:** the app shows the plan. You say yes and touch the card three times.

**Afterwards:** give the new files to every machine that trusts your root, before the old list ends.

**When it stops:** publish nothing from that run. The app says how to start again.

</div>

<div data-way="cli">

**On the command line**

1. **Read the plan.** Before the renewal is due, it says from which day it is, and which card signs.

   ```sh
   ritueel --dir ROOT apply --plan-only
   ```

2. **Renew.** Plug in the card that the plan names. Type its PIN once and touch it three times.

   ```sh
   ritueel --dir ROOT apply
   ```

3. **Publish** these from the new folder of `trust/`, before the old list ends: `ca-bundle.pem`, `root-list.json`, `root-list.jws` and `keyring.gpg`.

If that card cannot be used, take the other one. The reason is recorded:

```sh
ritueel --dir ROOT apply --with root-b --reason "why"
```

This way was tried with simulated cards only.

</div>

## If it stops

Publish nothing from a stopped run. Close it, then run `apply` again. It asks for every touch again.

```sh
ritueel --dir mykey status
ritueel --dir mykey close NAME --reason "why"
```

| What you see | Help |
|---|---|
| The touch came too late. | [touch-late](../help.md#touch-late) |
| Wrong PIN. | [pin-wrong](../help.md#pin-wrong) |
| The plan is too old. | [plan-out-of-date](../help.md#plan-out-of-date) |
| A plan is open. | [plan-open](../help.md#plan-open) |

## Sources

- Tested with test keys only, on YubiKeys with firmware 5.8.0 and an arm64 Linux board, on 2026-12-28, with a moved program clock ([the renewals](../research/rehearsal-of-the-renewals-on-real-cards-2026-12-28.md)).
- Not tried on a real card: the root renewal with the card whose turn it is not.
- The rules: records [0007](../decisions/0007-changing-and-losing-a-root.md) (rules 16 to 19), [0020](../decisions/0020-a-list-of-owners-and-cards-in-the-persons-own-folder.md) (rule 16).

Checked against the repository: 2026-12-30.
