# We sign our project's releases.

## The pain

- A key expired, and we learned it when something stopped working.
- If our root were lost tomorrow, we would have no tested way back.

## What to do

- Today: [sign a release with an OpenPGP key on a card](guides/openpgp-sign-releases.md).
- Sign with cosign together with OpenPGP, never instead: RPM and DEB need OpenPGP.
- Keep the [OpenPGP root](learn/chain-openpgp.md) in a [cloud key](learn/choosing-where-a-root-lives.mdx) (not built yet).
- Or keep it on two [root cards](how-it-works/index.mdx#root-card) (works today, in part).
- Or in a locked file, with a risk: a copy leaves no trace (not built yet).

## What not to do

- A root key in an unlocked file: whoever copies it can sign.
- One card alone: no second key.

## What ritueel does for you

ritueel plans each [ceremony](glossary.md), the rare use of the root; a person confirms it. It makes the two main keys of a release key on two root cards, tried on simulated cards only<span data-until="next-release">; not in 0.2.0</span>. It cannot yet make the signing key below them or renew them, and it does not publish releases.

---

### Next to what you already run

| Tool | Answers |
|---|---|
| YubiKey, cloud key | Where the key is kept. |
| Pipeline, cosign | Who signs releases. |
| Script, wiki page | How it was done. |
| ritueel (partly built) | The rare root ceremony, checked and recorded. |

Aim: in three years, another person repeats the ceremony, and a yearly drill tries recovery.

---

**ritueel: a command-line program for root keys. In test; version 0.2.0 is an unsigned pre-release.**

Built today: [the list of commands](reference/commands.md).

**[Sign a release with a key on a card](guides/openpgp-sign-releases.md)**

## Read next

- [The OpenPGP chain](learn/chain-openpgp.md)
- [Where a root key lives](learn/choosing-where-a-root-lives.mdx)
- [OpenPGP or Sigstore](guides/openpgp-and-sigstore.md#both-together)

[Status of this case](/status/#case-2) · [All cases](/)
