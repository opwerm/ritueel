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
| In the app, `ritueel app` | "Renew for a year" <span data-until="next-release">Not in 0.2.0.</span> |
| One command | `ritueel keys renew` <span data-until="next-release">Not in 0.2.0.</span> |
| Try it | [With made-up cards](/try/): it shows the plan only |

The app and `ritueel keys renew` renew **test keys on test cards only**. Other keys are renewed with `apply`.

| Where your main keys live | Renewal |
|---|---|
| On two cards | With `apply`, proven with test keys only. |
| In a locked file | **Not in this version** |
| In a cloud key service | A certificate root in AWS KMS, with `apply`. <span data-until="next-release">Not in 0.2.0.</span> |

## When

`ritueel status` says from 4 months before an end that a renewal is due. It warns 60, 30 and 14 days before. It speaks only when you run it.

## The calendar file

ritueel writes one calendar file with the days from which you can renew and the days on which keys end<span data-until="next-release">. It is not in 0.2.0</span>. It names no person, card or address. The ends of revocation lists (CRLs) and of intermediates are not in it.

```sh
ritueel files calendar
ritueel --dir mykey files calendar
```

The first line takes the keys on your list of owners. The second takes one folder. Each writes `ritueel-dates.ics`. In the app, the button "Save a calendar file" appears after it made or renewed keys, and saves the file into your folder Documents. Import the file in your calendar, and save it again after each renewal.

<!-- picture: try-walk 42-left | What is left to do, with the calendar file. -->

Without the file, put these dates in your own calendar. Add the second one in any case.

| Date | Put in |
|---|---|
| 4 months before an end | "Renew keys" |
| 24 months after the standby key was made | "Bring the standby card home" |

<div data-switches></div>

## Your GPG key

This renews your day-to-day keys, your mail key and, when needed, your main key.

<div data-way="app">

**In the app** <span data-until="next-release">Not in 0.2.0.</span> Test keys only, tried on simulated cards only.

<!-- picture: walk-changes 02-renew-plan | The plan of a renewal. -->

**What to prepare:** the root card of the key that you publish, and its PIN.

**What happens:** choose "Renew for a year". The app says the new last day and the number of touches. You press "Start" and touch the card. When nothing is due yet, it says from which day ritueel renews.

**Afterwards:** publish your public key again, and put the root card back in its place.

**When it stops:** publish nothing from that run. The app says what to do.

Extending the standby key in the app is **Not in this version**. Use the command line.

</div>

<div data-way="cli">

**On the command line**

`ritueel keys renew` asks one thing at a time, for test keys<span data-until="next-release">. It is not in 0.2.0</span>. For your own keys:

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

**In the app** <span data-until="next-release">Not in 0.2.0.</span> Test keys only, tried on simulated cards only.

<!-- picture: walk-changes 41-key-root | The page of a certificate root. -->

**What to prepare:** the card that the app names, and its PIN.

**What happens:** choose "Renew for a year". The app says the new last day and the number of touches. You press "Start" and touch the card.

**Afterwards:** give the new files to every machine that trusts your root, before the old list ends.

**When it stops:** publish nothing from that run. The app says what to do.

Renewing a root in a cloud key service in the app is **Not in this version**. Use the command line.

</div>

<div data-way="cli">

**On the command line**

`ritueel keys renew` also renews a root, for test keys<span data-until="next-release">. It is not in 0.2.0</span>. For your own root:

1. **Read the plan.** Before the renewal is due, it says from which day it is, and which card signs.

   ```sh
   ritueel --dir ROOT apply --plan-only
   ```

2. **Renew.** Plug in the card that the plan names. Type its PIN once and touch it as often as the plan says: three times, or two for a root for certificates only.

   ```sh
   ritueel --dir ROOT apply
   ```

3. **Publish** these from the new folder of `trust/`, before the old list ends: `ca-bundle.pem`, `root-list.json`, `root-list.jws` and, when the root has a GPG key, `keyring.gpg`.

If that card cannot be used, take the other one. The reason is recorded:

```sh
ritueel --dir ROOT apply --with root-b --reason "why"
```

This way was tried with simulated cards only.

A root in AWS KMS has no card. Run `apply` with the AWS profile of the ceremony role<span data-until="next-release">. It is not in 0.2.0</span>. It was never run against the real AWS KMS.

```sh
ritueel --dir ROOT apply --ceremony-profile NAME
```

</div>

## If it stops

Publish nothing from a stopped run. Close it, then run `apply` again. It asks for every touch again. For a certificate root, use `ROOT` in place of `mykey`.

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
- The app, `ritueel keys renew` and the calendar file: tried on simulated cards only.
- AWS KMS: tried against a made-up service only.
- Not tried on a real card: the root renewal with the card whose turn it is not.
- The rules: records [0007](../decisions/0007-changing-and-losing-a-root.md) (rules 16 to 19), [0020](../decisions/0020-a-list-of-owners-and-cards-in-the-persons-own-folder.md) (rule 16).

Checked against the repository: 2026-12-31.
