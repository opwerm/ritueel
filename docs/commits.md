# I sign my commits and my own releases.

## The pain

- I have no GPG key yet, or my main one is a file on my laptop.
- If it were copied or lost, I would have no tested way back.

## What to do

- Today: [sign git commits with a key on your card](guides/openpgp-sign-git.md).
- No GPG key yet? [Try it](/try/#/make/gpg) with made-up cards. A first key on two root cards was tried on simulated cards only<span data-until="next-release">, and is not in 0.2.0</span>.
- Keep your [main GPG key](learn/chain-openpgp.md) offline in an encrypted file, with two copies.
- Better: two main keys, one born on each of two [root cards](how-it-works/index.mdx#root-card), tried with test keys only.
- Put signing and login subkeys on a [day-to-day card](how-it-works/index.mdx#day-to-day-card), tried with test keys.
- Sign your own releases with cosign, and add OpenPGP where users need it.

## What not to do

- A main key on one card alone: no second key.
- A main key or subkeys as files on your daily machine.

## What ritueel does for you

ritueel takes over your main key, or makes two new ones on root cards. It binds to it the subkeys born on your day-to-day card. It does not sign your commits: your card does that each day.

---

**ritueel: a command-line program for root keys. In test; version 0.2.0 is an unsigned pre-release.**

Built today: [the list of commands](reference/commands.md).

**[Make your GPG key](guides/main-keys-on-cards.md)** on GitHub · [Install ritueel](install.md) · [Sign git commits and tags](guides/openpgp-sign-git.md)

## Read next

- [Where a root key lives](learn/choosing-where-a-root-lives.mdx)
- [How a YubiKey holds keys](learn/how-a-yubikey-holds-keys.md)
- [OpenPGP or Sigstore](guides/openpgp-and-sigstore.md#both-together)

[Status of this case](/status/#case-3) · [All cases](/)
