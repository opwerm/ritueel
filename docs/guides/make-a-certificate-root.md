# Make a certificate root

## In short

| | |
|---|---|
| You get | A certificate root with two keys, one on each card. |
| You need | Two root cards, paper, a pen, a USB stick. |
| Time | A rehearsal took about 6 minutes, with a script typing. Plan more. |
| Afterwards | Every machine that must trust you needs the root certificate. |

## Where is this?

| Where | How |
|---|---|
| In the app <b data-until="app">Not built</b> | "Make my own certificate root" |
| One command <b data-until="goal-commands">Not built</b> | `ritueel keys make root` |
| Try it | [With made-up cards](/try/) |

ritueel is early: an unsigned pre-release for Linux, reviewed by nobody outside. The steps below use root cards that hold your own GPG key already: [Make your GPG key](make-a-gpg-key.md). A root for certificates only can also prepare its own cards, tried on simulated cards only<span data-until="next-release">, and not in 0.2.0</span>: [a certificate root without a GPG release key](company-root-on-two-cards.md). Practise on spare cards first.

<div data-switches></div>

<div data-place="cards">

<!-- include: prepare-your-cards.md -->
[Prepare your cards](prepare-your-cards.md)
<!-- /include -->

## On two cards

Built in part: proven with test keys only. A lost root card cannot be replaced yet.

<div data-way="app">

## In the app <b data-until="app">Not built</b>

<!-- picture: walk-root 01-result-cards | What you will have. -->

**What to prepare**

- Two root cards, and their PINs.
- A name for the root, for example "Example Lab Root".
- Two places for the cards, and two other places for the files that can end a key.
- Paper and a pen, if you want recovery keys.

**What happens:** the app shows the result, then the plan. You say yes, and it asks for one card at a time.

<!-- picture: walk-root 08-keys-touch | A card waits for your touch. -->

**Afterwards:** save the root certificate file, give it to your machines, and put the cards in two places. Then sign for your service.

**When it stops:** nothing is signed by half. The app says what is unchanged and what to do.

</div>

<div data-way="cli">

## On the command line

`ROOT` is the folder of the certificate root. `mykey` is the folder of your GPG key, with both root cards in it. `REV` is an empty folder on a USB stick, outside both.

1. **Make the folder.** You get starter files. No key and no card is touched.

   ```sh
   ritueel new ROOT
   ```

2. **Say what you want.** In `ROOT/ritueel.yaml`, write `name` and `release_address`. Both are signed into the keys. Add:

   ```yaml
   root_keys:
     - {label: A, card: root-a}
     - {label: B, card: root-b}
   backup_recovery: true
   ```

3. **Write a file for each card.** `other_rows` is the part that your GPG key uses.

   ```yaml
   # ROOT/want/cards/root-a.yaml (and root-b.yaml)
   version: 1
   serial: "00000001"
   kind: root
   applications: [piv]
   other_rows: [2]
   ```

4. **Ask for the card secrets.** No card is needed. You see one folder in `requests/` for each card.

   ```sh
   ritueel --dir ROOT apply
   ```

5. **Answer each request.** Copy one request folder into `mykey/requests/`. Run `apply` there. Type a new hand-over passphrase twice. Copy the answer file back. Do the same for the other card.

   ```sh
   ritueel --dir mykey apply
   ```

6. **Read the plan.** Check the name and the address. You see the cards, the touches and the files.

   ```sh
   ritueel --dir ROOT apply --plan-only
   ```

7. **Make the root.** Plug in both root cards, or one. With one, ritueel tells you when to change. Write each paper on two sheets. Touch each card when it blinks. Compare the fingerprints, then type `yes`.

   ```sh
   ritueel --dir ROOT apply --revocation-dir REV
   ```

8. **Check.** `check history` has no finding. `status` shows both keys and the end of the root list.

   ```sh
   ritueel --dir ROOT check history
   ritueel --dir ROOT status
   ```

## Put it all away

| Thing | Where |
|---|---|
| The two cards | One in each of two places. |
| Recovery papers, one of each key | With each card. |
| `REV`, two copies | Apart from cards and folder. |
| `recovery-software.age` | A password manager, for example. |
| Its passphrase | On paper, apart from the file. |

Delete the answer files (`.age`) in `ROOT/requests/`.

</div>

</div>

<div data-place="cloud">

## In a cloud key service

A certificate root in a cloud key service is **Not built**. ritueel cannot make or use a key there.

</div>

<div data-place="file">

## In a locked file

A real certificate root in a locked file is **Not built**. It waits for a key store that locks its file.

Built today is a test root in files, for practice. It can never become a real one.

<div data-way="app">

The app will not offer a real root in a file until it is built. <b data-until="app">Not built</b>

</div>

<div data-way="cli">

```sh
ritueel new --test-root practice
ritueel --dir practice apply --key-dir practice-keys
```

</div>

</div>

## Next: sign an intermediate

A service makes its own key and asks your root to sign it. You get a certificate back.

| Where | State |
|---|---|
| In the app: "Sign an intermediate" | **Not built** |
| `ritueel keys sign intermediate` | **Not built** |
| What goes in and comes back | [The hand-off contract](../reference/hand-off-contract.md) |

A root signs nothing below it today. Every year, [renew it](renew.md).

## If it stops

A birth is never resumed. Publish nothing from it. Destroy the papers of that run. Then close it and run step 7 again with a new empty folder.

```sh
ritueel --dir ROOT status
ritueel --dir ROOT close NAME --reason "why"
```

| What you see | Help |
|---|---|
| The touch came too late. | [touch-late](../help.md#touch-late) |
| A card was unplugged. | [card-unplugged](../help.md#card-unplugged) |
| Wrong PIN. | [pin-wrong](../help.md#pin-wrong) |
| A part of the card is in use. | [card-not-empty](../help.md#card-not-empty) |
| A plan is open. | [plan-open](../help.md#plan-open) |

## Sources

- Tested with test keys only, on YubiKeys with firmware 5.8.0 and an arm64 Linux board: the birth on 2026-12-27 ([rehearsals](../research/rehearsals-on-real-cards-2026-12-27.md)). It took 40 touches and about 6 minutes.
- Not tried: a real root, another card model, a loss of power.
- The rules: records [0003](../decisions/0003-root-cards.md), [0019](../decisions/0019-a-gpg-key-and-a-certificate-root-are-two-ways.md) and [0024](../decisions/0024-ritueel-also-signs-a-plain-request.md).

Checked against the repository: 2026-12-30.
