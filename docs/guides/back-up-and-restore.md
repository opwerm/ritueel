---
title: Back up and restore
description: Back up the bundle, the revocation signatures and the PINs, then prove it by restoring on a clean machine and comparing the result with the cards.
sidebar:
  order: 6
---

*Partly built. The commands `ritueel check restore` (for a copy of the key folder of a person who brought an old key), `ritueel check history` and `ritueel status` are built. The other steps of this guide are done by hand. Read [The history](/learn/the-history/) first for what is kept, where, and why.*

## What you start with

- The bundle in its repository, with two remotes. Its history is the write-once part.
- The revocation signatures in their two places.
- The PINs you type in the password manager.
- The passphrases of the sealed files, written down apart from the key folder. On the command line each sealed file has its own. In the app, one passphrase serves all sealed files of one owner ([record 0026](../decisions/0026-one-passphrase-for-the-sealed-files-of-an-owner.md)) <span data-until="next-release">Not in 0.2.0.</span> A key in a locked file has a passphrase of its own.
- The recovery key, apart from the cards and apart from its passphrase ([record 0002](../decisions/0002-where-a-key-lives.md)). The sealed secrets of the cards are in the bundle; the PUK and the management key are not kept by hand ([record 0003](../decisions/0003-root-cards.md)).
- A clean machine, or a freshly made user account.

## Back up

1. **Push the bundle** to both remotes, and check each shows the latest commit.
2. **Note the end of the history** that ritueel printed, apart from the repository.
3. **Check the revocation files:** both places hold them, and each digest equals the one in the bundle. A root for certificates only has no revocation signature, only a removal file for each root key <span data-until="next-release">(not in 0.2.0)</span>.
4. **Check the second card** is where you think it is.
5. **Check the PINs** are in the password manager, one entry per card. Check that you have each passphrase of a sealed file, and that the recovery key and its passphrase are in two different places.

## Restore, as a drill

0. **Run the check on a copy of a person's own key.** `ritueel check restore --key-dir COPY --expect-last DIGEST --accept-not-run 3 --dir BUNDLE`, the line that `apply` prints after an adoption ([the next steps](/guides/after-a-ceremony/#what-ritueel-prints)), opens the copy of the key directory under its passphrase and checks the key file and the revocation files against the bundle ([the check](/reference/drill/#the-restore-check)). It writes one report into the bundle, `drills/<time>-restore.json`, and it does not check the cards, the cloud keys or the signed commits. It refuses a bundle with no old key brought in, and a company's bundle. The steps below say what a restore by hand does, so you can do each once.
1. **Clone the bundle** on the clean machine from the remote, and verify the signed commits.
2. **Verify the chain.** `ritueel check history`, then compare the end of the history with the note. Result: the history is whole.
3. **List the state.** `ritueel status`. Result: the roots, the intermediates and what expires when.
4. **Compare with the keys.** For each root key, read the serial and fingerprint from the card or the cloud key and compare with the bundle. Result: the bundle describes the keys you hold.
5. **Walk through a loss.** Take one rehearsal card out of use and follow [A lost root card](/guides/lost-root-card/) with the stored revocation signature.

## How you know it worked

Every comparison matches, and the walk-through ends with the checks of the lost-card guide. The drill's report says how long each step took.

Run this on test keys first, then once on the real ones, and then once a year.
