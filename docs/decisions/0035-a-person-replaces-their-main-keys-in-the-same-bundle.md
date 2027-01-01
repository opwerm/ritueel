# 0035 — A person replaces their main keys in the same bundle, one replacement at a time

**Status:** Accepted
**Date:** 2027-01-01

## Decision

1. A person replaces a published key and its standby in the same bundle: one ceremony births two new main keys on two root cards, one to publish and its standby.
2. The old published key takes the part that the adopted key has in the first birth ([record 0008](0008-a-persons-own-key.md), rules 19 and 22): on its root card it certifies both new keys, and the new published key certifies its standby.
3. The entry of the new published key names the old one in `replaces` and gives the wanted end of the overlap in `overlap_until`; ritueel fills in neither.
4. A key takes the place of the main key that vouched for it as the published key, also while the older key is not revoked, when it has vouched for a standby of its own and the older key has vouched for that standby too; at most one key follows another in this way.
5. ritueel makes one replacement at a time: it plans no new pair while an adopted key, or an older published key, is not ended.
6. ritueel plans no new pair when the old published key is revoked, or when that key or a day-to-day key that it binds ends before `overlap_until`; the person renews first.
7. The old published key ends with the "superseded" revocation that was made at its birth, and no card is asked for.
8. A main key that is being replaced ends as "superseded" only when its day is over and [record 0007](0007-changing-and-losing-a-root.md), rule 8, is met for a person; `retire_on` with `retire_reason` at its entry gives another day than the recorded one, and "compromised" works on any day.
9. The standby of the old published key stays its standby and never becomes the published key once rule 4 has named another; after the old published key has ended, `status` asks the person to end that standby too, and nothing forces it.
10. A standby that is made during the overlap, behind the new published key, is certified by the new published key alone; [record 0008](0008-a-persons-own-key.md), rule 34, asks a second certification of the adopted key only.
11. During the overlap, new day-to-day keys are bound under the new published key only, and the keys of a lost day-to-day card are still revoked by the main key that bound them.

## Why

- A birth in a new bundle cannot bring the old key along: its secret part never leaves the card, so no vouch joins the two keys, and the history, the calendar and the check of what is still needed are split over two folders.
- The first birth already has the ceremony, the vouches and the overlap that a replacement needs. Record 0019, rule 11, asks for one way.
- The published key is read from the vouches and not from a new member, so a bundle of an earlier version reads as before: none has a key that vouches for a standby while the key that vouched for it is another born key.
- Who holds only the card of a standby can make that standby vouch for a key of its own. The vouch of the older key for the new standby (rule 4) is what they cannot make.
- One replacement at a time keeps one answer to "which key do people use", and one day to wait for.
- The stored revocation ends a key whose card is lost, too.
- Rule 34 of record 0008 says that a standby that is not revoked is never replaced. Here the old standby stays the standby of the old key, and the new one is that of the new key.

## What it costs

- The person needs two more root cards, and new day-to-day cards or new names of delegations.
- Three or four main keys stand in one trust set for the length of the overlap.
- An earlier version refuses a bundle with such a birth. The combination of `certifier`, two keys and `overlap_until` in the plan is fixed from its first release on.
- The stored revocation carries the date of the birth. Sequoia then accepts signatures that are newer than a later self-signature of the key ([measured](../research/revocation-made-ahead-2026-12-26.md)). The guide and `revoke` say so.
- When the new published key and its standby are both lost during the overlap, no key can be bound; the old key is not taken back.
- Pages to change: the personal key, the commands, the transitions, the ceremony folder, and the guide of main keys on root cards.

## Roads not taken

- **A new bundle for the new pair.** It needs no new rule, but it loses the vouch and the one history, and record 0007 refuses it for a root.
- **End the standby, make a new one, end the published key.** It works today, but the old and the new key are never valid together.
- **A fresh "superseded" revocation, signed by the old card at the end.** Old signatures would stay good in Sequoia, but a lost card would block the end, and record 0008, rule 23, would change.
- **Replace while the adopted key is still valid.** It saves waiting, and gives three generations of keys at once.
- **End the old standby by force.** It was never published, so nobody depends on its end.

## Not yet proven or only proposed

- **Not yet proven.** The birth with an old published key as certifier has not run on real cards ([#44](https://github.com/opwerm/ritueel/issues/44)).
- **Proposed.** The same replacement for a software project, whose keyring file must hold both pairs. Not in the first version of this ([#13](https://github.com/opwerm/ritueel/issues/13)).
