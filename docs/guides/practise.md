# Practise first

## In short

| | |
|---|---|
| You get | The same steps as for real keys, with no risk to them. |
| You need | A browser. For cards: spare cards only. |
| Time | Not measured with a person. |
| Afterwards | Reset the spare cards, or keep them for the next time. |

Do this before your first real keys, and again before a change that you never made.

## Where is this?

| Where | How |
|---|---|
| In the app <b data-until="app">Not built</b> | "Practise with test cards" |
| One command <b data-until="goal-commands">Not built</b> | `ritueel practise` |
| Try it | [With made-up cards](/try/) |

<div data-switches></div>

## In the browser

[Try it](/try/) runs in your browser with made-up cards. No card is read, and nothing is sent. Walk through "make", "lost or stolen" and "add a card".

A made-up card shows the steps. It does not show how your own card and computer behave.

## With spare cards

A spare card never holds a real key. It may be reset. ritueel gives a test key and a test root a mark of their own: `TEST ONLY`.

<div data-way="app">

**In the app** <b data-until="app">Not built</b>

<!-- picture: walk-changes 83-practise | The plan of a practice. -->

**What to prepare:** spare cards, two for a certificate root and three for a GPG key.

**What happens:** the same steps as for real keys. ritueel refuses your real cards.

**Afterwards:** nothing is published. A test root can never become a real one.

**When it stops:** as with real keys. Close it, or go on.

</div>

<div data-way="cli">

**On the command line**

Use a GPG home of its own, so that your real one stays untouched. Every card file says `kind: rehearsal`.

For a GPG key:

1. **Make a throw-away key** in that GPG home. Each user ID ends in ` (TEST ONLY)` after the name.
2. **Make the test folder.**

   ```sh
   ritueel new --template personal --test-root practice
   ```

3. **Follow** [Make your GPG key](make-a-gpg-key.md) with `practice` in place of `mykey`. Write the same marked name in `ritueel.yaml` and in the user ID file.

For a certificate root:

1. **Make the test folder.**

   ```sh
   ritueel new --test-root practice-root
   ```

2. **Follow** [Make a certificate root](make-a-certificate-root.md) with `practice-root` as your folder.

Do not publish anything from a practice. Do not trust a test root on a machine that matters.

</div>

## Practise a loss

After the keys exist, take one spare card away. Then follow [A card is lost or stolen](a-lost-card.md). Measure how long it takes you.

## Reset the cards

<div data-way="cli">

`ykman piv reset` puts the PIV part of a card back to factory state. It erases the keys on it.

```sh
ykman piv reset
ykman piv info
```

`ykman piv info` warns that the PIN is the default one. For the day-to-day keys, reset the OpenPGP application with the tool of the card maker. Unplug every real card first.

</div>

<div data-way="app">

The app does not reset a card. Use the tool of the card maker, with only spare cards plugged in.

</div>

## Check that it worked

<div data-way="app">

The app shows the practice key as a test key, with nothing left to do.

</div>

<div data-way="cli">

```sh
ritueel --dir practice check history
ritueel --dir practice status
```

`check history` has no finding. `status` says that the key is a test key.

</div>

## If it stops

A practice stops like a real run. Read the help code, close the plan and try again. That is part of the practice.

```sh
ritueel --dir practice status
ritueel --dir practice close NAME --reason "why"
```

| What you see | Help |
|---|---|
| The touch came too late. | [touch-late](../help.md#touch-late) |
| Wrong PIN. | [pin-wrong](../help.md#pin-wrong) |
| A card was used before for something else. | [card-not-for-this](../help.md#card-not-for-this) |
| The test mark does not fit. | [written-file](../help.md#written-file) |

## Sources

- The test key and its mark: the [reference of a person's key](../reference/personal-openpgp.md#a-test-key). The test root: the `--test-root` flag of `ritueel new`, read on 2026-12-30.
- Real cards were [tested](../tested.md) with test keys on YubiKeys with firmware 5.8.0, on 2026-12-27 and 2026-12-28.
- Not tried: this practice by a person, the cards of the kind `rehearsal` on every step, another card model.

Checked against the repository: 2026-12-30.
