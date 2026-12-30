# 0027 — A person without an old GPG key starts with two main keys on cards

**Status:** Accepted
**Date:** 2026-12-30

## Decision

1. A person who has no GPG key starts with the birth of two main keys on two root cards: one to publish and one as its standby. No key is adopted first. This amends rules 4, 5 and 19 of [record 0008](0008-a-persons-own-key.md).
2. The published key certifies the standby. No other key certifies either of them.
3. After the birth everything is as record 0008 says for two keys born on cards. Its rules about the adopted key do not apply.

## Why

Proposal: [#245](https://github.com/opwerm/ritueel/issues/245).

A person who wants a first GPG key on a card would have to make a key in a file, only to adopt and replace it. Such a key can be copied and needs a safe place. A key that was born on a card never existed anywhere else, and this way is also shorter.

## What it costs

- It is the largest change of the engine for the app: the search for the next step, the wanted files, the birth record and the checks all expect an adopted key.
- Each check that refuses a bundle without an adopted key has to be proven again for both kinds.

## Roads not taken

- **Make a key in a file first, then replace it.** No new code, but more steps and a key that can be copied, for nothing.

## Not yet proven or only proposed

- **Not yet proven.** The whole way. Nothing of it is built ([#245](https://github.com/opwerm/ritueel/issues/245)).
- **Proposed.** The ceremony record of the birth says that no earlier key was adopted, and a check compares that with the bundle ([#245](https://github.com/opwerm/ritueel/issues/245)).
- **Proposed.** What a person can do who finds an old key afterwards ([#245](https://github.com/opwerm/ritueel/issues/245)).
