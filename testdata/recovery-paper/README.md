# Recovery paper test vectors

Fixtures for [the paper of a recovery key](../../docs/reference/recovery-paper.md), version 1. Another program that writes or reads the paper must give these results. Every seed here is a test seed that anybody can read; none is a key.

`v1/manifest.json` has two lists. `papers` gives a seed, its eight lines and the SHA-256 of its ML-KEM-1024 public key. `lines` gives typed lines with their number. An accepted line names its eight bytes. A refused line names its reason: `length`, `character` or `check-digits`. A change that flips an outcome is a new version of the form, in a new folder.

`just check-vectors` computes the lines and the check digits again and checks every case. It does not compute ML-KEM. The Go tests of `internal/recoverypair` check the public keys.
