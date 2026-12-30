# I sign my commits and my own releases.

## The pain

- My OpenPGP primary key is a file on my laptop.
- A copy of that file would leave no trace.
- If my primary key were lost tomorrow, I would have no tested way back.

## What to do

- Today: [sign git commits with a key on your card](guides/openpgp-sign-git.md).
- Keep your [OpenPGP primary key](learn/chain-openpgp.md), the main key, offline in an encrypted file. Keep two copies in different places.
- Better: two main keys, one born on each of two [root cards](how-it-works/index.mdx#root-card) (works today, proven with test keys only). Never a file.
- Put a signing subkey and an authentication subkey on a [day-to-day card](how-it-works/index.mdx#day-to-day-card) (ritueel makes them on the card: works today).
- Sign your own releases with cosign, and add OpenPGP where users need it.

## What not to do

- A primary key on one card alone: no second key.
- A primary key or subkeys as files on your daily machine.

## What ritueel does for you

ritueel adopts your primary key, or makes two new ones on root cards, and binds to it the subkeys born on your day-to-day card. It does not sign your commits: your card does that each day.

---

**ritueel: a command-line program for root keys. In test; version 0.2.0 is an unsigned pre-release.**

Built today: [the list of commands](reference/commands.md).

**[Make your GPG key](guides/main-keys-on-cards.md)** on GitHub · [Install ritueel](install.md) · [Sign git commits and tags](guides/openpgp-sign-git.md)

## Read next

- [Where a root key lives](learn/choosing-where-a-root-lives.mdx)
- [How a YubiKey holds keys](learn/how-a-yubikey-holds-keys.md)
- [OpenPGP or Sigstore](guides/openpgp-and-sigstore.md#both-together)

[Status of this case](/status/#case-3) · [All cases](/)
