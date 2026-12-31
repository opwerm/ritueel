# Make a certificate root

## In short

| | |
|---|---|
| You get | A certificate root with two keys, one on each card. |
| You need | Two root cards and a USB stick. Paper and a pen for recovery keys. |
| Time | A rehearsal took about 6 minutes, with a script typing. Plan more. |
| Afterwards | Every machine that must trust you needs the root certificate. |

## Where is this?

| Where | How |
|---|---|
| In the app, `ritueel app` | "Make my own certificate root" <span data-until="next-release">Not in 0.2.0.</span> |
| One command | `ritueel keys make root` <span data-until="next-release">Not in 0.2.0.</span> |
| Try it | [With made-up cards](/try/) |

ritueel is early: an unsigned pre-release for Linux, reviewed by nobody outside. Practise on spare cards first. The app and `ritueel keys make root` make **test keys on test cards only**. For a root that you will use, take the `apply` steps under "Command line".

<div data-switches></div>

<div data-place="cards">

<!-- include: prepare-your-cards.md -->
[Prepare your cards](prepare-your-cards.md)
<!-- /include -->

## On two cards

Proven with test keys only. Replacing a lost root card, or adding a root key later, is **Not in this version**.

<div data-way="app">

## In the app

<span data-until="next-release">Not in 0.2.0.</span> Tried on simulated cards only. You need Linux with Chrome or Chromium.

```sh
ritueel app
```

<!-- picture: walk-root 01-result-cards | What you will have. -->

**What to prepare**

- Two new root cards, with the PIN they came with. A GPG key is not needed.
- A name for the root, for example "Example Lab Root". Letters, digits, single spaces and hyphens, at most 45.
- One new passphrase of 15 characters or more.
- Two places for the files that can end a key, and two places for the cards.

This root is for certificates only, and has no backup recovery keys. A root on the two cards of your GPG key is **Not in this version** of the app.

**What happens:** the app shows "This is what you will have", then "This is what we will do". You press "Start".

1. Name your root, choose one passphrase, and choose two places for files.
2. Make the two root cards ready.
3. Make the two root keys, and save the files that can end a key.
4. Take your root certificate. It is a file with the name of your root and the ending `.pem`.
5. Put the root cards away.

<!-- picture: walk-root 08-keys-touch | A card waits for your touch. -->

**Afterwards:** give the root certificate file to your machines. Then sign for your service.

**When it stops:** the app says what is wrong and what to do. You can go on later.

</div>

<div data-way="cli">

## One question at a time

<span data-until="next-release">Not in 0.2.0.</span> `ritueel keys make root` asks the same things as the app, in the terminal. It makes test keys on two new test cards only, and no backup recovery keys. At the end it prints the `apply` commands that do the same. It was tried on simulated cards only.

## With `apply`

These steps use root cards that hold your own GPG key already: [Make your GPG key](make-a-gpg-key.md). The root gets a GPG key for releases too. For a root that needs no GPG key, see the section "A certificate root without a GPG release key" of [the longer guide](https://github.com/opwerm/ritueel/blob/main/docs/guides/company-root-on-two-cards.md) on GitHub<span data-until="next-release">, not in 0.2.0</span>.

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

5. **Answer each request.** Copy one request folder into `mykey/requests/`. Run `apply` there. Type the passphrase of that card's sealed file, and a new hand-over passphrase twice. Copy the answer file back. Do the same for the other card.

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

A certificate root can have its one key in AWS KMS<span data-until="next-release">. It is not in 0.2.0</span>. It was tried against a made-up service only, **never against the real AWS KMS**. Try it in a test account first, and do not trust it with a root that you need.

<div data-way="app">

A root in a cloud key service in the app, or in `ritueel keys make root`, is **Not in this version**. Use the command line.

</div>

<div data-way="cli">

1. **Make the account and its roles:** [Prepare the cloud root](prepare-the-cloud-root.md).
2. **Make the folder,** then write the block `aws_kms`, the root key `{label: A, store: aws-kms}` and `aws-kms` in `policy.stores` ([the block](../reference/kms-root.md#ritueelyaml)).

   ```sh
   ritueel new ROOT
   ```

3. **Read the plan.** It asks AWS nothing.

   ```sh
   ritueel --dir ROOT apply --plan-only
   ```

4. **Make the root.** Give the AWS profiles of the admin role and the ceremony role.

   ```sh
   ritueel --dir ROOT apply --revocation-dir REV --admin-profile NAME --ceremony-profile NAME
   ```

ritueel cannot adopt a key that exists already: **Not in this version**.

</div>

</div>

<div data-place="file">

## In a locked file

A real certificate root in a locked file is **Not in this version**. It waits for a key store that locks its file.

Built today is a test root in files, for practice. It can never become a real one.

<div data-way="app">

A root in a locked file in the app is **Not in this version**.

</div>

<div data-way="cli">

```sh
ritueel new --test-root practice
ritueel --dir practice apply --key-dir practice-keys
```

</div>

</div>

## Next: sign an intermediate

A service makes its own key and asks your root to sign it. You get a certificate back. [Sign an intermediate](sign-an-intermediate.md) has the steps.

| Where | State |
|---|---|
| App "Sign an intermediate", and `ritueel keys sign intermediate` | Root on two cards, test cards only. <span data-until="next-release">Not in 0.2.0.</span> |
| `ritueel apply` | Root on cards or in AWS KMS. <span data-until="next-release">Not in 0.2.0.</span> |
| Renewing an intermediate | **Not in this version** |

The app and `apply` were tried on simulated cards only. What goes in and comes back is in [the hand-off contract](../reference/hand-off-contract.md). Every year, [renew the root](renew.md).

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
- The app, `ritueel keys make root`, a certificate-only root and signing an intermediate: tried on simulated cards only.
- AWS KMS: tried against a made-up service only.
- Not tried: a real root, another card model, a loss of power.
- The rules: records [0003](../decisions/0003-root-cards.md), [0019](../decisions/0019-a-gpg-key-and-a-certificate-root-are-two-ways.md) and [0024](../decisions/0024-ritueel-also-signs-a-plain-request.md).

Checked against the repository: 2026-12-31.
