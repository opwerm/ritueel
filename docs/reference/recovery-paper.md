---
title: The paper of a recovery key
description: The form of the paper that holds the ML-KEM half of a backup recovery key, its lines, check digits and head, with test values.
sidebar:
  order: 18
---

*The birth of a company's root on two root cards makes and reads it (`internal/recoverypair`). This is version 1 of the form. From the first version, 0.1.0, on, the form is [fixed](https://github.com/opwerm/ritueel/blob/main/GOVERNANCE.md#formats-fixed-by-the-first-version): 8 lines and their check digits. This page and SHA-256 are enough to write the reader again.*

A backup recovery key is a pair. One half is a P-384 key on a card. The other half is an ML-KEM-1024 key, and it exists on this paper only. The paper is written by hand and never printed. The reasons are in [record 0015](../decisions/0015-a-backup-recovery-key-is-a-pair.md).

## What is written

The 64-byte seed of the ML-KEM-1024 key, as FIPS 203 defines it: `d`, then `z`, 32 bytes each.

The seed is cut into 8 lines of 8 bytes. Line 1 holds bytes 0 to 7, line 8 holds bytes 56 to 63.

```
ritueel recovery paper, version 1
key: A
public half: c7b8fa0a

1  0008 20C2 0A1G 7G52
2  0G28 A1C6 0T3G FE5B
3  1048 J2CA 1A5G Q5NX
4  1G68 T3CE 1T7G ZE5B
5  2089 24CJ 2A9H 77E9
6  2GA9 A5CP 2TBH FB51
7  30C9 J6CT 3ADH QBXE
8  3GE9 T7CY 3TFH Z790
```

This is a test paper: its seed is the bytes 0 to 63.

## The head

The head is not secret. It has the name of the form with its version, the label of the key and the public half. The public half is the first 8 hexadecimal characters of SHA-256 over the 1568-byte ML-KEM-1024 public key. It tells two papers apart.

## A line

A line has its number, 1 to 8, and 16 characters in four groups of four.

| Characters | What they hold |
|---|---|
| 1 to 13 | One zero bit, then the 64 bits of the line, big-endian, 5 bits each. So character 1 is 0 to 9 or A to F. |
| 14 to 16 | The check digits: a number of 15 bits, the highest 5 bits first. |

The alphabet is Crockford base32. A character stands for its place in this text, from 0 to 31:

```
0123456789ABCDEFGHJKMNPQRSTVWXYZ
```

The check digits are the first 15 bits of SHA-256 over these 34 bytes, in this order:

| Bytes | Content |
|---|---|
| 25 | The ASCII text `ritueel recovery paper v1`, with no end mark. |
| 1 | The number of the line, 1 to 8, as one byte. |
| 8 | The eight bytes of the line. |

The first 15 bits are the first two bytes of the digest, read big-endian, without the lowest bit.

## Reading

1. Take away every space and every hyphen.
2. Read lower case as upper case. Read O as 0, and I and L as 1.
3. Refuse U and every character that is not in the alphabet.
4. Refuse a line that has not 16 characters, or whose first character is above F.
5. Compute the check digits of the eight bytes. Refuse the line when they differ from characters 14 to 16.

## What the checks find

The number of the line is under the check digits, so a line in the place of another is refused. The check digits are a hash, so no kind of error is found every time. About one wrong line in 32,768 passes.

A wrong check digit is always found. In one test run, 21 of 793,600 lines with one wrong character passed. None of 23,263 swaps of two neighbours passed, and none of 11,200 lines in the place of another. Measured 2026-12-27, with `go test -v` on 200 test seeds.

The public key that the record keeps finds the rest of the errors in `d`, lines 1 to 4. It cannot find an error in `z`, lines 5 to 8, because `z` is no part of the public key. `z` only shapes the answer to a damaged ciphertext. So such an error does not stop a backup from being opened.

## Test values

The [test vectors](https://github.com/opwerm/ritueel/tree/main/testdata/recovery-paper) have three seeds with their lines, and lines that a reader must accept or refuse.
