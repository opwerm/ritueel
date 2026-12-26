# 0016 — A backup of a bundle is one closed file that its storage cannot open

**Status:** Proposed
**Date:** 2026-12-27

## Decision

1. A backup of a bundle is one closed file. It holds the bundle and, where a root key lives in a key file, the holder's key directory.
2. It also holds the revocation signatures and the removal authorisations of the keys. This is one of the places that [record 0007](0007-changing-and-losing-a-root.md), rule 23, asks for; the bundle itself still never holds them.
3. It never holds a PIN, a passphrase, the paper half of a recovery pair ([record 0015](0015-a-backup-recovery-key-is-a-pair.md)) or a private key in clear.
4. A root key on a card or in KMS is not in it, because nobody can copy such a key. Its backup is the second card or the second Region ([record 0002](0002-where-a-key-lives.md), rule 5).
5. The files inside keep their own locks. Whoever opens the backup still needs the passphrase of a key file to use its key.
6. The storage that keeps the file cannot open it. The storage sees its size, its time and a name that says nothing about the content.
7. The backup opens with FIDO keys of the holder, at least two of them, or with a way that is written on paper.
8. No single key opens both a key file and its passphrase. When the password manager opens with the same FIDO key as the backup, the passphrases of root key files lie on paper.
9. A backup has at least two copies. One of them lies outside the storage service and outside the holder's house, and it opens without any service.
10. The program that opens the backup lies beside that copy. The passphrases do not.
11. The holder makes a new backup after every ceremony. It is a new file and never overwrites an older one.
12. An older backup that is handed back as the newest one is found by comparing the end of the history with the holder's print of it ([record 0006](0006-bundle-history-and-trust-files.md), rule 11).
13. The yearly drill opens one copy from each place and runs the restore check on it.

## Why

A bundle is part of the identity of every key, and losing it is a loss (record 0006, rule 11). A git remote keeps it, but the remote reads its names, card serial numbers and addresses, and it must not hold the revocation signatures. One closed file can hold all that a restore needs and can lie with anybody. A copy outside every service breaks a circle: a service whose recovery depends on ritueel cannot be the only place of ritueel's own backup.

## What it costs

- Whoever opens the backup can end the holder's keys with the revocation signatures inside (rule 2).
- The copy outside the house has to be renewed by hand after every ceremony.
- The holder needs a second place outside the house for the passphrases, or has to know them by heart (rule 10).
- One more format, and one more small program that must still run in ten years.
- A lost FIDO key has to be replaced in every backup that is still used.

## Roads not taken

- **The revocation signatures apart from the backup.** Opening the backup could then not end a key, but there is one more thing to store twice and to find on a bad day.
- **Only git remotes.** Nothing new to build, but the remote reads the whole bundle, and the revocation signatures and key files need another way.
- **A backup that the storage service can open.** The service could check and restore it, but whoever takes over the service gets the closed key files, the serial numbers and the addresses.
- **The only backup in a service.** No copy to renew by hand, but when that service is lost, its own way back may be lost with it.
- **One outer lock and no inner ones.** Fewer passphrases, but one opened backup would then give away the root key files.
- **Overwriting the last backup.** One file to look after, but one bad backup would destroy the last good one.

## Not yet proven or only proposed

- **Not yet proven.** Nothing of this is built. The restore check exists for a copy of a person's own key directory ([#22](https://github.com/opwerm/ritueel/issues/22)).
- **Proposed.** The format of the closed file, its paper way and the program that opens it. They are to come from a shared library and not from ritueel ([#22](https://github.com/opwerm/ritueel/issues/22)).
