---
title: A lost root card
description: A root card is lost, stolen or compromised. Revoke its root keys, publish the new root list and keyring, add a replacement root key, re-certify intermediates.
sidebar:
  order: 2
---

*Partly built. The steps for a person are built. For a company's root on two root cards, the revocation and the replacement of the key are built and tested on simulated cards only. `ritueel cards lost`, and the page of the card in `ritueel app`, lead through the parts that are built, with test keys on test cards only. They do not make a new key for a certificate root yet; `ritueel apply` does. The revocation behaviour of the verifiers was measured on 2026-11-01 (see [OpenPGP release keys](/learn/openpgp-release-keys/#revocation)); the drill has not run. The adoption drill (M4) will rehearse this page.*

Until the revocation reaches outsiders, whoever holds the card **and** its PIN can sign things they trust. A card without its PIN locks after three wrong tries, which limits the exposure. Act in this order.

A person's main key on a lost card is different. Follow [the steps for a person](#a-persons-main-key), not [the steps for a company's root](#steps-for-a-companys-root).

## A person's main key

These steps are built. They passed a [rehearsal on real cards](../research/rehearsals-on-real-cards-2026-12-27.md) with test keys, on one card model and firmware; no real ceremony has been held. Use them when the card of the published primary is lost, broken or stolen. The reason is always *compromised*, also when the card was lost safely ([why](/reference/personal-openpgp/#when-the-published-primary-is-lost)). The standby takes over. The lost card is not needed.

1. **Fetch** the *compromised* revocation file of the published primary from one of its two places. Have the standby's card and its PIN at hand.
2. **Close** an open ceremony attempt, if there is one: `ritueel close`.
3. **Revoke:** `ritueel revoke KEY --reason compromised --material FILE`. `KEY` is the label of the published primary, such as `B`. It needs no card. The standby is now the published primary.
4. **Publish:** run `ritueel keys publish`. It sends the ended key and the standby that took over. Or publish by hand the two `.asc` files that `revoke` names.
5. **Edit the root file.** Take the entry of the revoked key out. Give the standby's entry `role: published`, with `replaces` and the same `overlap_until` as before. Keep its `card` and `user_ids`, and keep the entry of the adopted key. If you had [no key before](main-keys-on-cards.md#with-no-key-before), there is no such entry: write `replaces: none` and no `overlap_until`. If the root file says `encryption: true`, raise `encryption_generation` in the same edit. The new published primary gets a new encryption key, and a backup made under an earlier primary is never loaded for it. The number tells the two apart. A number that an earlier key already has is refused, and then nothing is planned, not even the set-up of a card.
6. **Add a new day-to-day card:** a card file of its own, and delegations with new names that name it. An old card is never written again, and it still reads old mail. A request that was made for an earlier primary is not used again; make a new one.
7. **Run `ritueel apply`** again and again until it says `nothing to apply`. It sets up the new card, makes the signing and authentication keys, makes the encryption key, and loads it. The new published primary signs on its root card.
8. **Check:** `ritueel check history` passes. `ritueel status` says that a new standby is due, and nothing else about the main keys.
9. **Delete** the working copy of the revocation file. Keep the stored copies.

Until step 7 is done, nothing under the new published primary signs or decrypts. During the overlap, the old cards of the adopted primary still work. With no key before, you have no such cards.

## Steps for a company's root

Use these steps when one of the two root cards of [a company's root](/guides/company-root-on-two-cards/) is lost, stolen or broken. The reason is always *compromised*, also when the card was lost safely ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 13). The lost card is not needed.

**Steps 1 to 5 are built,** and tested on simulated cards only. No release has step 3 yet.

You need:

- the *compromised* revocation file of the lost root key and its removal authorisation, from one of your two stored copies. Their names end in `.compromised.asc` and `.removal.jws`. A [certificate root](/guides/company-root-on-two-cards/#a-certificate-root-without-a-gpg-release-key) has the second file only: leave `--material` out, and there is no keyring and no revocation file to publish;
- the other root card, and its PIN.

1. **Revoke the root key.** Plug in the other root card and run `ritueel revoke KEY --reason compromised --material FILE --removal FILE`. `KEY` is the label of the lost key, such as `A`. The command checks both files, says what stops being trusted, and asks you to type the first 8 characters of the pin. Then it asks for the PIN of the other card, and for one touch. It asks for two touches when the other key has a list of revoked certificates (a [CRL](/reference/crl/)), which it signs again. Result: a new trust set without the lost root key. The other root key signed its root list, and the removal authorisation is in the list. So a host that took a thief's list takes this one ([the way back](/reference/root-list/#how-a-host-reads-it)).
2. **Publish what the command names.** Do it now, by hand: the root list, the CA bundle, the keyring, and the revocation file of the lost key beside the keyring. When the new set holds a `crl-<label>.pem` of the other key, publish that too. Give new pins to each host that has only the pins of this root and no list yet. Your pipeline builds the keyring package and signs it with the current subkey. Result: clients that fetch the root list stop trusting the lost root key, and users of `gpg` and Sequoia (`sqv`) who receive the revocation stop trusting the lost primary. New installs and package updates carry only the surviving root key. **For apt users the new keyring is the revocation:** `gpgv` ignores revocation signatures, so the lost primary stops being trusted only when the keyring package without it is installed.
3. **Add a replacement root key.** In `root_keys` of `ritueel.yaml`, take the entry of the lost key out and write one with a new label and a new card. Write no `replaces`: the lost key signs no more, and the new one takes its empty place. The number of entries is the number of root keys you intend to have. The lost card is refused as the new card, also when you found it again. Then run `ritueel apply` with the surviving card and the new card ([all steps](/guides/company-root-on-two-cards/#add-a-root-key)). The surviving root key vouches for it with an X.509 cross-certificate, and its primary is certified by the surviving primary. A certificate root has the cross-certificate only. The surviving root key and the new root key both sign the new root list, and the new root key makes its own revocation signatures and removal authorisation: store them apart, as you did for the first keys. Result: two root keys again.
4. **Re-certify what chained only to the lost root key.** With alternating years this is the normal case: the intermediates of the year the lost card signed are signed again by the surviving card, over the same keys, without replacing any of them. Ask each service for a new request over its same key, and put it into a folder of `requests/` with a new name ([renewing an intermediate](/reference/ceremony-record/#renewing-an-intermediate)). Run `ritueel apply`, as a ceremony of its own, once for each. `apply` names each service that needs a new request, and takes a request that is there before it adds the root key, so you need not wait for step 3. `ritueel status` calls them critical until then ([root transitions](/reference/transitions/#revoking-a-root-key)). A key that can be copied is certified again only within three years of its first certificate; after that the service makes a new key. Result: no intermediate has a certificate that depends on the lost root key.
5. **Publish the new trust files with the replacement root key.** Do it at once: the lost key is off the list already, so nothing overlaps.
6. **Keep the record.** `revoke` writes a ceremony record. Copy the bundle to another disk or stick, and commit it.

After step 2, `ritueel status` shows the alert `root-set`: one root key is left. Keep its card safe until step 3 is done. [The yearly renewal](/guides/company-root-on-two-cards/#renew-each-year) goes on with it.

**If a card is lost while three keys are active,** two keys stay after the revocation, and `revoke` needs the cards of both. One `revoke` takes one key. If a key was made to replace the lost one, its place is taken already and step 3 falls away.

**If two of three cards are lost at once,** `revoke` cannot take either key off the list, because each `revoke` needs a card that is lost. It writes nothing and says what to do by hand: publish the revocation file of each lost key, tell every host and user in another way to trust only the key that is left and to take no later root list, and make a new root in a new bundle.

**If both root cards are lost,** no key can sign a new root list. `ritueel revoke` then writes nothing and says what is left: publish the revocation file of each key, tell every host and user in another way to take the old root out, and make a new root in a new bundle.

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
