# What happens to a root over its life?

A root lives for years, and most of that time it waits. This page follows the few rituals that interrupt the waiting. They are the same for the root of your certificates and for your main GPG key. The page assumes the [basics](what-is-a-root.mdx#keys-from-zero).

ritueel can do a part today. It makes and renews your GPG key and a company's certificate root, tried with test keys. It signs intermediates under a certificate root, tried on simulated cards only<span data-until="next-release">, and 0.2.0 signs none</span>.

| Ritual | When | What changes |
|---|---|---|
| [Create](#create) | Once | A new key exists in its key store. |
| [Sign](#sign-intermediates-or-subkeys) | When a key below the root is needed | That key gets authority. |
| [Record and back up](#record-and-back-up) | After every ceremony | The history says what was done, and a loss can be survived. |
| [Renew](#renew) | Every year | The same key gets a new end date. |
| [Replace](#replace) | On an event, or when the time limit ends | A new key takes the place of the old one. |
| [Revoke](#revoke) | After a theft or a loss | A key is declared untrustworthy. |
| [Recover](#recover) | After a loss | The chain is whole again. |

## Create

A root key is made at a *ceremony*, a planned and recorded occasion on which a root is used. First you decide [where the key lives](choosing-where-a-root-lives.mdx), its name, its algorithm and its lifetime. The key is made in the place where it will live.

Three more things are made at the same time:

- the **evidence of where it was born**, such as a statement signed by the card;
- the **revocation material**, kept apart from the key;
- the **second key**, if you use cards: an independent key on a second card, never a copy.

Practise on test keys first. The first ceremony is the one you have practised least.

## Sign intermediates or subkeys

The root gives authority to the keys that do the daily work. It certifies an *intermediate*, or your main GPG key binds a *subkey*. Before it signs, you check the request and the proof of where the new key lives.

## Record and back up

Each ceremony leaves one record. It says what was signed, with which key, and what outsiders now see. It holds no secret, and it names the record before it, so the records form a chain.

Then copy the records to another place. Check that the second card and the revocation material are where you think they are. Once a year, practise getting everything back on a clean machine.

## Renew

Renewing is the yearly ritual, and the standards call it *re-signing*. The **same key** gets a **new end date**: an intermediate gets a new certificate, or a subkey gets a new binding. Each use also extends a main GPG key by about three years.

It is cheap, and it changes nothing for anyone who already trusts the key. A lost or forgotten key ages out, and the owner stays in practice.

## Replace

Replacing is a larger event. A **new key** takes the place of the old one, and everything that trusted the old key must learn the new one. So you do it only for a reason:

- a security advisory for the card or the service;
- an algorithm that is no longer advised;
- a lost card, or a card at the end of its life;
- a suspected theft;
- a new key store.

A time limit applies too. A key in a file is replaced after three years at the latest, because a copy leaves no trace. A root key on a card or in the cloud is replaced after 15 years at the latest. The standards call this *rotating*.

The rule: **renew every year, and replace on an event or at the time limit.**

## Revoke

Revoking declares a key untrustworthy now. It is the emergency exit, and you prepare it when the key is born. Not every program reads a revocation. See [revoke](revoke.md).

## Recover

You recover after a card is broken, stolen or left in a taxi. You revoke the lost key, make a replacement, and sign again what depended only on the lost key. See [recover](recover.md) and [from one root to another](transitions.md).

## Not built yet

- Replacing a company's roots, and the restore check of a company's roots.
- A second root key after a company's root key is revoked.

Built, with limits: cloud root keys in AWS KMS were never run against the real service. Signing intermediates and revoking a company's root key were tried on simulated cards only.<span data-until="next-release"> None of these three is in 0.2.0.</span>

## Sources

- What is built: [built so far](../reference/cli.md#built-so-far) and [the restore check](../reference/drill.md).
- Time limits and events: records [0002](../decisions/0002-where-a-key-lives.md) and [0007](../decisions/0007-changing-and-losing-a-root.md).
- The reasons at length: [renew](re-sign.md) and [replace](rotate.md).

Checked against the repository: 2026-12-30.
