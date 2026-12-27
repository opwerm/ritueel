# 0015 — A backup recovery key is a pair: P-384 on a card and ML-KEM-1024 on paper

**Status:** Accepted
**Date:** 2026-12-27

## Decision

1. A backup recovery key opens the holder's backups when every key of daily use is lost. It is a pair of two private keys, one ECDH P-384 key and one ML-KEM-1024 key. A backup opens only with both halves.
2. The halves are joined as the IETF drafts for `MLKEM1024-P384` describe it. Every file closed to a pair carries the version of that form.
3. A copy that is meant to be kept for years is not closed in this form until the drafts are finished.
4. A holder with two root cards has three pairs: one for each root card and one in software. A backup is closed to all three, and each pair opens it alone.
5. The P-384 half of a root card's pair is the `backup-recovery` key of [record 0003](0003-root-cards.md), rules 25 and 26. It is used for this pair and for nothing else.
6. The ML-KEM half of a root card's pair exists on paper only. ritueel makes it in memory, shows it once at the terminal and writes it to no file. It is never in the bundle, a backup, a password manager or a ceremony record.
7. The person writes the paper by hand and never prints it, because a printer may keep what it printed. The paper has numbered lines, each with check digits of its own, and names the form that it follows. When it is typed in, ritueel says which line is wrong.
8. In the ceremony that makes the pair, the person types the paper back. ritueel opens a test file with the typed half and the card, and goes on only when that worked.
9. The papers of both root cards lie at both places where the cards are kept. A paper has no passphrase, because it opens nothing without the card and its PIN.
10. The pair in software is one file with both halves, closed with a passphrase of its own. The file may lie in a password manager. The passphrase lies on paper and never in that password manager.
11. The ceremony record holds both public halves of a root card's pair, the version of the form and the attestation of the P-384 half. It says that the ML-KEM half was made in software and is not attested.
12. A half never joins another half. When one half is lost or seen by somebody else, the holder makes a new pair with two new halves.
13. New backups are closed to the new set of pairs. An older copy that nobody can change stays as it is and opens with the other pairs. When a whole pair is stolen, the holder also replaces the secrets inside the backups.
14. Once a year the holder tests each pair: the paper alone against its recorded public half, the card alone with one key agreement, and then one real backup with a pair.
15. ritueel makes the pairs and hands over their public halves. The program that closes the backups is not ritueel ([record 0003](0003-root-cards.md), rule 30).

## Why

Somebody who copies a closed backup today can keep it until a quantum computer opens P-384. ML-KEM protects against that, and it is young. With both, a fault in one of them opens nothing. The YubiKeys of today cannot hold an ML-KEM key, so that half needs another place. On paper it does not travel with the backups that it protects. Three pairs mean that one lost card or one lost paper loses no backup.

## What it costs

- The weakest pair decides, and that is the one in software: its file holds both halves, and only the passphrase protects it.
- The person copies about 64 bytes by hand for each card, twice, and types them back.
- Losing every copy of a paper ends that pair, although the card still works.
- The drafts can change. Then the backups are closed again; the keys stay.
- A backup needs a small program of its own to be opened, and that program has to be kept with the backups.
- The yearly ceremony gets longer (rule 14).

## Roads not taken

- **P-384 alone.** The card holds the whole key and there is no paper, but a copy taken today can be opened by a later quantum computer.
- **ML-KEM alone.** One key and one paper, but a fault in a young algorithm would open every backup, and no card takes part.
- **The ML-KEM half on the card too.** No paper, but no YubiKey that can be bought today does it; Yubico has a [beta for tests](https://www.yubico.com/pqc-beta-program/) (read 2026-12-26).
- **The ML-KEM half as a closed file in the bundle.** Nothing to write by hand, but it would travel with the backups that it protects.
- **A passphrase on the paper half.** A thief needs one thing more, but so does the holder, and the card and its PIN already stand in the way.
- **One ML-KEM half for both cards.** One paper instead of two, but one lost or stolen paper would touch both pairs.
- **ML-KEM-768 with X25519, the pair that age has built in.** Every current age program opens it, and it serves for copies that are kept for years until the drafts are finished (rule 3). But its card half would be an X25519 key, a second kind of key that ritueel would have to make and check on a root card.
- **Only one pair, in software.** It is simple, but one lost file or passphrase loses every backup.

## Not yet proven or only proposed

- **Not yet proven.** That a pair opens with a real root card and a touch. Simulated cards did it. atoom's driver has agreed P-384 keys on a real card, with a key that asks for no touch ([#3](https://github.com/opwerm/ritueel/issues/3)).
- **Not yet proven.** The birth of a company's root makes the three pairs, but it is switched off in releases and has run on simulated cards only ([#3](https://github.com/opwerm/ritueel/issues/3)).
- **Proposed.** The number of lines on [the paper](/reference/recovery-paper/) and the form of the check digits. They can change until the first release ([#3](https://github.com/opwerm/ritueel/issues/3)).
- **Proposed.** How a new P-384 half is born on a card whose slot is in use, when only the paper was lost (rule 12) ([#3](https://github.com/opwerm/ritueel/issues/3)).
