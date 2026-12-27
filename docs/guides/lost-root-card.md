---
title: A lost root card
description: A root card is lost, stolen or compromised. Revoke its root keys, publish the new root list and keyring, add a replacement root key, re-certify intermediates.
sidebar:
  order: 2
---

*Partly built: the steps for a root are not built yet. The steps for a person are built. The revocation behaviour of the verifiers was measured on 2026-11-01 (see [OpenPGP release keys](/learn/openpgp-release-keys/#revocation)); the drill has not run. For a root, this page is the plan that the commands `ritueel revoke` and `ritueel apply` will follow, and the adoption drill (M4) that will rehearse it.*

Until the revocation reaches outsiders, whoever holds the card **and** its PIN can sign things they trust. A card without its PIN locks after three wrong tries, which limits the exposure. Act in this order.

A person's main key on a lost card is different. Follow [the steps for a person](#a-persons-main-key), not the steps for a root.

## A person's main key

These steps are built. They passed a [rehearsal on real cards](../research/rehearsals-on-real-cards-2026-12-27.md) with test keys, on one card model and firmware; no real ceremony has been held. Use them when the card of the published primary is lost, broken or stolen. The reason is always *compromised*, also when the card was lost safely ([why](/reference/personal-openpgp/#when-the-published-primary-is-lost)). The standby takes over. The lost card is not needed.

1. **Fetch** the *compromised* revocation file of the published primary from one of its two places. Have the standby's card and its PIN at hand.
2. **Close** an open ceremony attempt, if there is one: `ritueel close`.
3. **Revoke:** `ritueel revoke KEY --reason compromised --material FILE`. `KEY` is the label of the published primary, such as `B`. It needs no card. The standby is now the published primary.
4. **Publish** by hand the two `.asc` files that `revoke` names.
5. **Edit the root file.** Take the entry of the revoked key out. Give the standby's entry `role: published`, with `replaces` and the same `overlap_until` as before. Keep its `card` and `user_ids`, and keep the entry of the adopted key. If the root file says `encryption: true`, raise `encryption_generation` in the same edit. The new published primary gets a new encryption key, and a backup made under an earlier primary is never loaded for it. The number tells the two apart. A number that an earlier key already has is refused, and then nothing is planned, not even the set-up of a card.
6. **Add a new day-to-day card:** a card file of its own, and delegations with new names that name it. An old card is never written again, and it still reads old mail. A request that was made for an earlier primary is not used again; make a new one.
7. **Run `ritueel apply`** again and again until it says `nothing to apply`. It sets up the new card, makes the signing and authentication keys, makes the encryption key, and loads it. The new published primary signs on its root card.
8. **Check:** `ritueel check history` passes. `ritueel status` says that a new standby is due, and nothing else about the main keys.
9. **Delete** the working copy of the revocation file. Keep the stored copies.

Until step 7 is done, nothing under the new published primary signs or decrypts. During the overlap, the old cards of the adopted primary still work.

## Steps for a root

**These steps are a plan. Do not expect them to run: they are not built.** `ritueel` has no command that revokes or replaces a company's root key. The words below say what such a command will do.

1. **Revoke the root key.** Fetch the stored revocation signature for your reason (*compromised* if the card may be in another's hands, *superseded* if it was lost safely) and the lost root key's removal authorisation, both made when the root key was born and stored apart from the card. Name the lost card as CARD, insert the surviving card, and run `ritueel revoke --card CARD --reason compromised --material FILE` (`--reason` and `--material` are proposed). Publish the new root list, with a higher trust sequence and without the lost root key: the surviving root key signs it, and the lost root key's removal authorisation is in the list, also when the card still works, because a change of the root keys needs the signature or the stored removal authorisation of every active root key ([the root list](/reference/root-list/#who-signs)), and because a host that took a thief's list takes the revoke list only if it names the lost root key ([the way back](/reference/root-list/#how-a-host-reads-it)). Revoke a stolen root key; do not retire it. If the removal authorisation is lost and the card still works, `revoke` goes on without it and warns that the list names no key, so a host that took a thief's list will not take it. For OpenPGP, publish the revocation signature that was made when the primary was born and stored apart from the card. The break-glass SSH CA key of the lost root key leaves the SSH CA key list with it. Result: clients that fetch the root list stop trusting the lost root key, hosts that fetch the SSH CA key list stop trusting its break-glass key, and users of `gpg` and Sequoia (`sqv`) who receive the signature stop trusting the lost primary. A user of `gpgv` or apt does not notice the signature; step 2 is what protects them.
2. **Publish new trust files without the lost root key.** A new CA bundle, and a new keyring file; your pipeline builds the package and signs it with the current subkey. The lost root key signs no more CRLs: it cannot sign one, and everything it issued dies with it. Result: new installs and package updates carry only the surviving root key. **For apt users this is the revocation:** `gpgv` ignores revocation signatures, so the lost primary stops being trusted only when the keyring package without it is installed.
3. **Add a replacement root key.** Write it in the wanted root file (`ritueel want`), on a fresh card or in a cloud key service; the number of keys in the file is the number of root keys you intend to have. Then run `ritueel apply` with the surviving card and the new card. The surviving root key vouches for it with an X.509 cross-certificate, and its primary is certified by the surviving primary. The surviving root key and the new root key both sign the new root list, and the new root key makes its own revocation signatures and removal authorisation: store them apart, as you did for the first keys. Result: two root keys again.
4. **Re-certify what chained only to the lost root key.** With alternating years this is the normal case: the intermediates of the year the lost card signed are signed again by the surviving card, over the same keys, without replacing any of them. Run `ritueel apply` again, as a ceremony of its own, with a fresh request from each intermediate over its same key; `ritueel status` calls them critical until then ([root transitions](/reference/transitions/#revoking-a-root-key)). Result: no intermediate has a certificate that depends on the lost root key.
5. **Publish the new trust files with the replacement root key,** after the overlap that your slowest client needs.
6. **Record it.** The ceremony record shows what was done, with which keys, and what outsiders now see.

If the pair of cards is shared by more than one bundle, run these steps in each bundle that has a root key on the lost card: the card is lost for all of them.

## How you know it worked

- A client with only the new root list refuses a certificate issued under the lost root key after the revocation.
- A host that had the old list refuses to accept an older list than the one it holds, unless the older list removes a root key of the held list and names each removed key in its `removals`: that is [the way back](/reference/root-list/#how-a-host-reads-it).
- A host that took a thief's list of the same root keys at a very high sequence, and has missed no list that removed a root key, takes your revoke list, which names the revoked key, and every list after it, and `ritueel verify root-list` prints `wayback` for the revoke list.
- A host that had the old list refuses a list that changes the root keys without the signature or the removal authorisation of every root key it holds ([the vectors](/reference/root-list/#test-vectors) show both).
- `gpgv` with the new keyring refuses a signature by a subkey the lost primary bound, because the new keyring no longer holds the lost primary. `gpgv` with the old keyring still accepts it, revoked or not.
- `sqv` with the old keyring and the revocation signature refuses it too. Do not use the exit status of `gpg --verify` for this check: it is 0 for a revoked key. Read `gpg --status-fd` for `REVKEYSIG`, or use `sqv`.

## What the drill checks

This walk-through is the adoption drill, in M4. It runs on software roots in CI, then on rehearsal cards; it is part of [adopting the roots](/guides/root-adoption/). It starts with keys A and B of one root and one intermediate, takes a card out of use, and ends when the steps above have run and the checks pass. It records how long each step took, so the real time from loss to refusal is known.
