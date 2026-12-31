# Practise first

## In short

| | |
|---|---|
| You get | The same steps as for real keys, with no risk to them. |
| You need | A browser. For cards: spare cards only. |
| Time | Not measured with a person. |
| Afterwards | Keep the spare cards for practice, or reset them. |

Do this before your first real keys, and again before a change that you never made.

## Where is this?

| Where | How |
|---|---|
| In the app | "Practise with test cards": **Not in this version** |
| One command | `ritueel practise`: **Not in this version** |
| Try it | [With made-up cards](/try/) |

<div data-switches></div>

## In the browser

[Try it](/try/) runs in your browser with made-up cards. No card is read, and nothing is sent. Walk through "make", "lost or stolen" and "add a card".

A made-up card shows the steps. It does not show how your own card and computer behave.

## With spare cards

A spare card never holds a real key. It may be reset. ritueel gives a test key and a test root a mark of their own: `TEST ONLY`.

<div data-way="app">

**In the app** <span data-until="next-release">Not in 0.2.0.</span>

There is no goal of its own for practice: "Practise with test cards" is **Not in this version**. But the app makes test keys on test cards only, so each goal in it is a practice. It is tried on simulated cards only.

**What to prepare:** new spare cards, with the PINs that they came with. A certificate root takes two. A GPG key takes two, and one for each day-to-day card.

**What happens:** choose "Make my GPG key" or make a certificate root, as for real keys. The name on your GPG key must end with `(TEST ONLY)`.

**Afterwards:** publish nothing. A test root can never become a real one.

**When it stops:** start the goal again, and it goes on.

The app remembers each card that it used. It does not take such a card as new again, also after a reset.

</div>

<div data-way="cli">

**With one command** <span data-until="next-release">Not in 0.2.0.</span>

`ritueel keys make gpg` and `ritueel keys make root` do the same as the app, at a terminal. They make test keys only. See [Make your GPG key](make-a-gpg-key.md) and [Make a certificate root](make-a-certificate-root.md).

**On the command line, step by step**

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

After the keys exist, take one spare day-to-day card away. Then follow [A card is lost or stolen](a-lost-card.md). Measure how long it takes you.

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

At the end the app says what is done. These are test keys: never rely on them.

</div>

<div data-way="cli">

```sh
ritueel --dir practice check history
ritueel --dir practice status
```

`check history` has no finding. `status` says that the key is a test key.

</div>

## If it stops

A practice stops like a real run. Read the help code and try again. After a stopped `apply`, close it first. That is part of the practice.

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

- The test key and its mark: the [reference of a person's key](../reference/personal-openpgp.md#a-test-key). The test root: the `--test-root` flag of `ritueel new`, read on 2026-12-31.
- Real cards were [tested](../tested.md) with test keys on YubiKeys with firmware 5.8.0, on 2026-12-27 and 2026-12-28, on the command line.
- Simulated cards only: the app and `ritueel keys make`.
- Not tried: this practice by a person, the cards of the kind `rehearsal` on every step, another card model.

Checked against the repository: 2026-12-31.
