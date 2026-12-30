# 0028 — An unfinished plan is kept in a small file in the owner's folder, and nothing rests on it

**Status:** Accepted
**Date:** 2026-12-30

## Decision

1. When a person has agreed on a result, ritueel keeps what was planned in a small file in the owner's folder ([record 0020](0020-a-list-of-owners-and-cards-in-the-persons-own-folder.md), rule 7). With it, ritueel can continue after a stop. This adds to rule 7 of record 0020.
2. The file holds no secret and no serial number of a card. It also does not hold the place of a locked key file or of a revocation file (record 0020, rule 3).
3. What is done is read from the bundle each time, never from this file.
4. The file is no yes. Each plan is shown and gets its own yes, as before.

## Why

Proposal: [#246](https://github.com/opwerm/ritueel/issues/246).

A plan with several cards can stop for a day: a card is missing, or the time is up. The bundle knows what was made, but not that a third card was planned.

## What it costs

- One more file and its format.
- Whoever can read the person's files sees the plan.

## Roads not taken

- **Write all wanted files at the start.** No extra file, but the engine takes them as wanted at once, and the adoption of an old key refuses them.
- **Ask again after each stop.** Nothing to keep, but the person answers the same questions again.

## Not yet proven or only proposed

- **Not yet proven.** The file and its format ([#246](https://github.com/opwerm/ritueel/issues/246)).
- **Proposed.** ritueel deletes the file when the plan is finished or dropped, and asks again when the file is lost ([#246](https://github.com/opwerm/ritueel/issues/246)).
