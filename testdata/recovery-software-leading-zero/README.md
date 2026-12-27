# Recovery pair in software, a private key with a leading zero

A second set of [the vectors of the recovery pair in software](../recovery-software/README.md), in the same form and with the same TEST passphrase. Its `p384_private` begins with a zero byte. About one real key in 256 does. A reader that drops leading zeros opens the first set and fails on this one.
