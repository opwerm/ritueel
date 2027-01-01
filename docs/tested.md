# What we tested on real cards

On 2026-12-27 and 2026-12-28 we ran four rehearsals on real cards, with test keys only. All passed. No real ceremony has been held yet. This page says what ran, what came out, and what is not proven.

## How we tested

- The cards were YubiKeys with firmware 5.8.0. Their keys were made for the test, and the cards were reset at the end.
- The computer was a small Linux board (arm64) with no swap.
- A script ran `ritueel` and typed the answers. A person touched the cards.
- On another computer, GnuPG and OpenSSL checked the files that came out.

## A person's keys

Two [primary keys](glossary.md) were born on two [root cards](how-it-works/index.mdx#root-card): one published, one standing by. Then we played what goes wrong in a life with keys.

| What we did | Result |
|---|---|
| The card of the published key is lost: revoke that key | The standby key took over. |
| Make a new standby key, and miss a touch | The run stopped and made no key. We closed it, and a new run started again. |
| Kill the program after the new key was made | The next run deleted that key and made another. |
| Put daily keys on a [day-to-day card](how-it-works/index.mdx#day-to-day-card) | The card signed and decrypted, each with a touch. |
| That card is lost too: revoke its keys | They were revoked. |

It took 36 touches and about 8 minutes. GnuPG accepted the certificates and the revocations: 54 checks, none failed. At the end our own test script, not ritueel, failed to reset one card; a second reset did it.

## A company's root

The two root keys of a company were born on two root cards, one on each. Each card also got a recovery key, which opens backups together with a sheet of paper. A third recovery key was made as a file with a passphrase.

| What we did | Result |
|---|---|
| Kill the program after the first card was done | The next run deleted those keys and made the root on both cards. |
| Open each recovery key on a card, with its paper and a touch | It opened. |
| Open the recovery key in the file, with its passphrase | It opened. |
| Use a wrong paper, or a wrong passphrase | Refused. |

It took 40 touches and about 6 minutes. OpenSSL and GnuPG accepted the root certificates, the keyring and the revocations.

## The yearly renewal

Keys end after about a year, so somebody has to renew them. We moved the clock of the program, not of the computer, to play the years.

| What we did | Result |
|---|---|
| Renew a person's daily keys after 340 days, and miss a touch | The run stopped. We closed it, and a new run renewed them. |
| A year later: make a new encryption key | The primary key was extended first, then the new key was made. |
| Bring the standby's card home after two years | It extended its own key. |
| Make a company's root with a recovery key that was made before | The root took it over. |
| Renew the company's root twice, a year apart | One card renewed it the first time, the other card the second time. |
| Open a sealed file with a card, its paper and no touch | Refused, and no file was left. With a touch it opened. |

It took 73 touches and about 13 minutes. GnuPG and OpenSSL accepted the renewed certificates and keyrings.

## What is not proven

- A real ceremony, with keys that somebody uses.
- Another card model or another firmware.
- A loss of power. We killed the program, but the card kept its power.
- The stop when swap appears during a run.
- The words on the screen, because a script answered them and not a person.
- Renewing a company's root with the card whose turn it is not. It is built, and tried with simulated cards only.
- What came after these rehearsals: a company's certificates under its root, retiring an old primary key, and replacing a company's lost root card. They come with the next version and did not run on a real card.

One finding from before is still open: a cut during a write can break the files on a USB stick ([issue #40](https://github.com/opwerm/ritueel/issues/40)). Keep a copy.

## Another card?

Today ritueel works with a YubiKey 5 that has firmware 5.7.4 or newer. On real cards we tested firmware 5.8.0 only. ritueel looks for YubiKeys only, so it does not see a card of another maker.

A card must be able to:

- **Make keys inside itself** that never leave it, on the curve P-384. Root keys are in its smart-card part called PIV. Keys for daily use are in its part called OpenPGP, which also needs X25519 to read encrypted mail.
- **Ask for a touch** each time a key is used.
- **Ask for a PIN**, block after a few wrong tries, and say whether its secrets are still the ones from the factory.
- **Prove where a key was made.** This is an attestation: a certificate from the card, signed under the maker's own root, that says the key was made inside the card and what the card asks before each use.

Why 5.7.4? Older firmware cannot hold a root ([record 0003](decisions/0003-root-cards.md)). ritueel checks an attestation against the maker's current root only, and Yubico signs under that root from firmware 5.7.4. One other card that we looked at, a Nitrokey 3, [could not give an attestation](research/nitrokey-3-as-a-piv-card-2026-11-05.md).

Do you want your card supported? Tell us with the form [My card is not supported](https://github.com/opwerm/ritueel/issues/new?template=another-card.yaml). You need a GitHub account, and what you write there is public. Do not write a serial number, a PIN, a key or a fingerprint. We read each request; it is not a promise.

## Read next

- The full reports: [the first two rehearsals](research/rehearsals-on-real-cards-2026-12-27.md) and [the renewals](research/rehearsal-of-the-renewals-on-real-cards-2026-12-28.md)
- [Status](/status/) and [roadmap](roadmap.md)
