# We sign our project's releases.

## The pain

- A key expired, and we learned it when something stopped working.
- If our root were lost tomorrow, we would have no tested way back.

## What to do

- Today: [sign a release with an OpenPGP key on a card](guides/openpgp-sign-releases.md).
- Sign with cosign together with OpenPGP, never instead: RPM and DEB need OpenPGP.
- Keep the [OpenPGP root](learn/chain-openpgp.md) in a [cloud key](learn/choosing-where-a-root-lives.mdx) (ritueel support planned, [M4](roadmap.md)).
- Or keep it on two [root cards](how-it-works/index.mdx#root-card) (ritueel support partly built, [M6](roadmap.md)).

M4 and M6 are milestones on the [roadmap](roadmap.md). ritueel can make a company's root on two root cards, proven with test keys only. It cannot yet sign a release key with it or renew it.

## What not to do

- A root key in a file: a copy leaves no trace.
- One card alone: no second key.

## What ritueel does for you

ritueel plans each [ceremony](glossary.md), the rare use of the root, and a person confirms it. So far it makes the root; it cannot yet certify a release key under it. It does not package or publish releases.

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

**ritueel: a command-line program for root keys. In test; its first version, 0.1.0, is an unsigned pre-release.**

Built today: [the list of commands](reference/cli.md#built-so-far).

**[Sign a release today](guides/openpgp-sign-releases.md)**

## Read next

- [The OpenPGP chain](learn/chain-openpgp.md)
- [Where a root key lives](learn/choosing-where-a-root-lives.mdx)
- [OpenPGP or Sigstore](guides/openpgp-and-sigstore.md#both-together)

[Status of this case](/status/#case-2) · [All cases](/)
