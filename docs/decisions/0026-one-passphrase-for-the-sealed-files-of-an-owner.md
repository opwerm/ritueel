# 0026 — One passphrase locks the sealed files of one owner, and the app holds it only while a plan runs

**Status:** Accepted
**Date:** 2026-12-30

## Decision

1. In the app a person chooses one passphrase for each owner ([record 0020](0020-a-list-of-owners-and-cards-in-the-persons-own-folder.md), rule 1). It locks the secrets of the cards and the backup of the encryption key, each file separately. This amends rule 15 of [record 0003](0003-root-cards.md) and rule 10 of [record 0008](0008-a-persons-own-key.md).
2. The passphrase has 15 characters or more ([record 0002](0002-where-a-key-lives.md), rule 28).
3. The app holds the passphrase in protected memory ([record 0017](0017-a-command-that-opens-a-secret-protects-its-memory.md)) until the plan ends or stops, and then wipes it. This amends rule 3 of record 0002. A PIN is never held in this way.
4. A main key in a locked file has a passphrase of its own.

## Why

Proposal: [#244](https://github.com/opwerm/ritueel/issues/244).

One key with two root cards and two day-to-day cards makes five sealed files. Nobody remembers five passphrases of 15 characters, so they end on one paper, and that paper opens everything. One passphrase says this openly, and a person can keep it well.

A plan is one sitting. Without rule 3 the person types the passphrase again in most steps, and learns to type it whenever a window asks.

A main key on a card does not depend on this passphrase.

## What it costs

- Whoever learns the passphrase and has the files can open all sealed files of that owner.
- The passphrase is in memory for the time of a plan, and not only for one step.
- A new passphrase does not lock the old files again.

## Roads not taken

- **One passphrase for each file.** A leak opens one file, but five passphrases end on one paper.
- **Ask for it at each step.** It is held for a shorter time, but it is typed again in most steps of one sitting.

## Not yet proven or only proposed

- **Proposed.** When the owner has a sealed file already, ritueel opens it with the typed passphrase before it locks a new one, so that a typing mistake makes no file that nobody can open ([#244](https://github.com/opwerm/ritueel/issues/244)).
- **Not yet proven.** The app itself, and the memory in which it holds the passphrase between two steps ([#244](https://github.com/opwerm/ritueel/issues/244)).
