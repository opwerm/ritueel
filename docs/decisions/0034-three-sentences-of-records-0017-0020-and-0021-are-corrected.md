# 0034 — Three sentences of records 0017, 0020 and 0021 are corrected

**Status:** Accepted
**Date:** 2026-12-31

## Decision

1. The button that adds a bundle from elsewhere is "Use my keys on another computer". This amends rule 10 of [record 0020](0020-a-list-of-owners-and-cards-in-the-persons-own-folder.md), which reads: "A bundle that lies elsewhere is added by "Open keys that I made before"." It reads: "A bundle that lies elsewhere is added by "Use my keys on another computer"."
2. Ending found keys takes one plan for each main key. This amends rule 11 of [record 0021](0021-ritueel-shows-where-a-public-key-is.md), which reads: "All choices become one plan, with the yes of a plan that signs." It reads: "The choices for each main key become one plan, with the yes of a plan that signs."
3. A person with swap need not change the computer where ritueel can give itself a place without swap. ritueel starts itself again, once, in a scope of the person's own systemd that cannot swap, and checks its protection there. Where that is not possible, it refuses as rule 4 of [record 0017](0017-a-command-that-opens-a-secret-protects-its-memory.md) says. This amends a cost in record 0017, which reads: "A person with swap has to change something on the computer before the first ceremony." It reads: "A person with swap has to change something on the computer only where ritueel cannot start itself again without swap."

## Why

Proposal: [#273](https://github.com/opwerm/ritueel/issues/273).

Building showed that these three sentences do not hold. The program stays as it is built and the records are corrected. They are one decision, because each of them only makes a record say what the program does.

- The app shows the new name of the button.
- A plan has one main key that signs. Keys under two main keys need two plans.
- ritueel starts itself again as [protection of secrets](../reference/cli.md#protection-of-secrets) describes. The check is the same, so rules 1 to 9 of record 0017 hold.

## What it costs

- A person with found keys under two main keys confirms two plans.
- On a usual Linux desktop ritueel depends on systemd to run with swap on. Elsewhere the person still switches swap off or allows the program to lock its memory.
- The three records need their status lines changed when this record is accepted.

## Roads not taken

- **Change the program to match the sentences.** The records stay as they are, but the button gets a less clear name, one plan would need two signing keys, and a person with swap is stopped again.
- **Three records.** Each one is smaller, but three records for three sentences make more to read.
- **Leave the records as they are.** No work, but a reader trusts a sentence that is wrong.

## Not yet proven or only proposed

- **Not yet proven.** Rule 2: ending a found key is written and tested with made-up cards, and is in no version yet ([#10](https://github.com/opwerm/ritueel/issues/10)).
