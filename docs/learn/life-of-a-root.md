# What happens to a root over its life?

A root lives for years, and most of what happens to it is waiting. This page follows one root through every ritual, in order, and says when each is done. The steps are the same for an X.509 root and an OpenPGP primary key; where they differ, the page says so. It assumes the [basics](what-is-a-root.mdx#keys-from-zero) and [the custody chain](custody-chain.md).

Built today: creating an X.509 test root in a key file, adopting a person's own OpenPGP key, and the restore and history checks. The rest is not built yet: see [Not built yet](#not-built-yet).

| Ritual | When | What changes |
|---|---|---|
| [Create](#create) | Once | A new key exists in its key store. |
| [Sign intermediates or subkeys](#sign-intermediates-or-subkeys) | When one is needed, then every year | A key below the root gets authority. |
| [Record](#record) | After every ceremony | The history says what was done. |
| [Back up](#back-up) | Right after creating, and after every change | Loss becomes survivable. |
| [Re-sign](#re-sign) | Every year | The same key gets a new validity. |
| [Rotate](#rotate) | On an event; a key in software also after at most three years | A new key replaces the old one. |
| [Revoke](#revoke) | On compromise or loss | A key is declared untrustworthy. |
| [Recover](#recover) | When a card or a key is lost | The chain is made whole again. |

## Create

A root key is created at a ceremony. The key is created in the key store where it will live: a card, a cloud key service or a key file. On a card or in a cloud service the key never leaves. First you decide the key store ([where a key lives](key-stores.md)), the name, the algorithm and the lifetime.

Three things are made at birth:

- the **evidence of where it was born**: a card's attestation, or a cloud key's description and policy;
- for an OpenPGP primary key, a **revocation signature**, kept apart from the card;
- the **second key**, on a second card, if you use cards: an independent key, never a copy.

Because a first ceremony is the one you have practised least, practise on test keys first. That is the point of a [drill](../guides/root-adoption.md).

## Sign intermediates or subkeys

A root with nothing below it is useless. The root authorises each intermediate CA, or binds each OpenPGP subkey, at a ceremony. It does so after checking the request and the proof of where the key lives. The result goes to the system or the person that holds the key.

For a person's OpenPGP key the same step puts subkeys onto a card. The card makes the key, and the primary key binds it. The signing and authentication subkeys are born on the card. An encryption subkey is made in software and loaded onto the card with a backup. Only the binding signatures come from the offline primary.

## Record

A ceremony without a ceremony record cannot be audited. The [history](the-history.md) gets one ceremony record for each ceremony. The record says what was signed, by which key, in which key store, and what outsiders now see. The record holds no secret and is chained to the one before.

## Back up

After the first ceremony, and after every change:

- push the bundle, with its [history](the-history.md), to its remotes;
- keep the [end of the history](../glossary.md) elsewhere;
- put the revocation signatures in their two places;
- check that the second card exists, in a second place;
- make sure the PINs are in the password manager.

Then practise getting it back. A restore drill on a clean machine is the proof.

## Re-sign

Re-signing is the ordinary yearly ritual. The **same key** gets a **new validity**. A certificate for an intermediate is issued again over the same public key, or a binding is signed again with a later expiry. At the same time, the ceremony extends the key that signs, because each use extends it by about three years.

Re-signing is cheap, and it changes nothing for anyone who already trusts the key. It keeps validity short, so a lost or forgotten key ages out, and it keeps the ceremony practised. The rule: **re-sign every year.** See [re-sign](re-sign.md) for the reasons.

## Rotate

Rotating is different: a **new key** replaces the old one. It is a larger event, because everything that trusted the old key must learn the new one. So it is done only when there is a reason:

- **On an event.** An event is:
  - an advisory that affects the card, its firmware or the service;
  - the deprecation of the algorithm;
  - a lost card or one at its end of life;
  - a suspected compromise;
  - a change of key store or of place.

  The yearly ceremony includes a review of the advisories, so that you do not miss this kind of event.
- **For a key in software, also after at most three years,** whatever else happened, because someone can copy a file without leaving a trace. Three years is the top of the usual lifetime for a private signing key. And a forced rotation keeps the rotate path exercised. A key on a card or in a cloud key service cannot be copied. And it has no such limit. You replace a root key there after 15 years at the latest.

The rule: **re-sign yearly; rotate on an event, and a key in software after at most three years.** See [rotate](rotate.md).

## Revoke

Revoking declares a key untrustworthy now. It is the emergency exit, and its material is made in advance. For OpenPGP, the material is a revocation signature made when the key was born. For X.509, it is a signed list that leaves the key out. For an intermediate, that list is a CRL from its root key. A revocation reaches different verifiers differently. See [what a revocation reaches](openpgp-release-keys.md#revocation). See [revoke](revoke.md).

## Recover

Recovering is what you do after a loss: a card broken, stolen or forgotten in a taxi. It is a revocation, a replacement key, and a re-signing of whatever chained only to the lost one. See [recover](recover.md) and [moving from one root to another](transitions.md).

Next: [revoke](revoke.md).

## Not built yet

- Cards and cloud keys as root keys, a second key on a second card, and a new OpenPGP primary key.
- A card's attestation, and a cloud key's description and policy.
- Certifying an intermediate from a request, and binding subkeys onto a card.
- Re-signing, rotating, revoking and recovering.
- The restore check of a company's roots.

## Sources

- [Built so far](../reference/cli.md#built-so-far)
- [Drills and the restore check](../reference/drill.md)

Checked against the repository: 2026-12-17.
