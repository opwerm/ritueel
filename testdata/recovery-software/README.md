# Recovery pair in software, test vectors

Fixtures for [the file of a recovery pair in software](../../docs/reference/recovery-software.md), version 1. Another program that reads the file must give these results. Every key here is a test key that anybody can read; none is a key.

`v1/manifest.json` names the files and gives the TEST passphrase.

| File | What it is |
|---|---|
| `v1/pair.age.b64` | The file of a pair, in Base64. The file itself is binary: decode it first. |
| `v1/content.json` | What the passphrase opens, byte for byte. |
| `v1/record.json` | The public record of the pair. |
| `v1/message.b64` | One message closed to the public halves, in Base64: the encapsulation of 1665 bytes, then the ciphertext. |

The message uses MLKEM1024-P384 with the KDF, the AEAD and the `info` of the manifest. It opens to the `plaintext` there. The additional data is empty.

`just check-vectors` checks the form of the files and that the public halves agree. It opens nothing: not the age file, and not the message. It derives no public half from a private one. The Go tests of `internal/recoverypair` do these.
