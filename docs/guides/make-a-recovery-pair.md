---
title: Make a recovery pair for backups
description: Make the pair of keys that opens your backups when every daily key is lost, keep its file and its passphrase apart, and check the copy that you keep.
sidebar:
  order: 9.7
---

At the end, you have a pair of keys to which your backups can be closed, a passphrase on paper and one closed file in your password manager. This guide is for a person who needs the pair before the company's root exists. The pair is made in software, on your own computer. What it is: [the file of a recovery pair in software](../reference/recovery-software.md).

`ritueel new recovery-pair` is new: it is in the repository and not yet in a release. It was tested with test values and not in real use. ritueel does not close backups: another program does that with the public file.

**Know this too.** Only the passphrase protects the closed file. Whoever has the file can try passphrases for as long as they like. The [company's birth](company-root-on-two-cards.md) can take this pair over later: then keep the label with your notes, because `ritueel.yaml` of the company names it. Without that, the birth makes a pair of its own.

## What to have ready

- A Linux computer of your own that you trust, and a terminal.
- Swap switched off, or a program that may lock its memory: see [protection of secrets](../reference/cli.md#protection-of-secrets). Otherwise ritueel refuses to run.
- No other programs open: no browser, no screen sharing, no remote session.
- A new passphrase of at least 15 characters, used for nothing else. Generate it, for example six random words or more. **Write it on paper first**, before you start. Never put it into the password manager that will hold the file, or into any file.
- A USB stick, or a new folder. It must not be a bundle or inside one. Call it `OUT`. A stick is better: the files leave the computer with it.

## Steps

1. **Make the pair.** Run `ritueel new recovery-pair --out OUT`. Type the passphrase from the paper twice. Nothing that you type is shown. Result: `OUT/recovery-software.age`, the closed file, and `OUT/recovery-software-pair.json`, the public halves. The screen shows the label of the pair and the SHA-256 of both files.
2. **Keep the file.** Put `recovery-software.age` into your password manager, as a file and with its name unchanged. Put the public file and the label beside it, if you like: neither is secret.
3. **Take it out again.** Download the file from the password manager into another empty folder, `BACK`. Use a second device if you have one.
4. **Check that copy.** Run `ritueel check recovery-pair BACK/recovery-software.age --public OUT/recovery-software-pair.json`. Type the passphrase **from the paper**, not from memory. Result: `recovery-software.age opens, and is the pair of recovery-software-pair.json`, with the same label and the same two digests as in step 1.
5. **Give the public file** to the program that closes the backups. Compare what it shows with what ritueel showed: the label of the pair, or the SHA-256 of the public file. Do not go on when they differ.
6. **Delete the loose copies:** the closed file in `OUT` and in `BACK`. Keep the public file if you need it for the yearly check. A deleted file on a disk or a stick may be read again by someone who has it, so keep the stick safe or destroy it.
7. **Keep the paper** where a person who has to recover your backups can find it, and apart from the password manager.

## Check that it works

Once a year, and after you change the password manager: take the file out again and run step 4. Then open one real backup with this pair, with the program that closed it ([record 0015](../decisions/0015-a-backup-recovery-key-is-a-pair.md), rule 14). Delete the loose copy afterwards.

## When a step stops

- **swap**: the program refused to run. Switch swap off, or give it the right to lock its memory. Nothing was written.
- **The two entries are not the same, or the passphrase is not accepted.** You have three tries. After them nothing was written: run the command again.
- **The folder of `--out` holds a file already.** ritueel never writes over a file. Give another folder, or, if a run that did not finish left the file there, delete it.
- **A write failed.** The words say which file to delete. Delete it and run again: the next run makes a new pair, so do not use the label of the stopped run.
- **`check recovery-pair` says that the file did not open.** Type the passphrase from the paper again. A changed file can say this too.
- **The check says that the file is damaged, or is not the pair of the public file.** Take another copy of the file. If none opens, make a new pair and have the backups closed again.

## What a loss means

- **The paper is lost, or the file is lost:** this pair opens nothing any more. A company's backups are also closed to the pairs of the root cards, which open them alone. Without another pair, a backup that was closed to this one alone cannot be opened.
- **Somebody saw the passphrase and may have the file:** make a new pair, close the new backups to it, and replace the secrets that the old backups hold ([record 0015](../decisions/0015-a-backup-recovery-key-is-a-pair.md), rules 12 and 13). An old copy of a backup that nobody can change still opens with the old pair.

## Why

The passphrase is written first, on paper, because a passphrase that is chosen at the prompt is easy to forget and hard to write down afterwards. The check in step 4 uses the copy from the password manager and the passphrase from the paper, because those are what you have on the day of a loss. The copy on the computer proves nothing about them.
