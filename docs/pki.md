# We run our company's private CA.

## The pain

- We renew certificates once a year and must find out again how.
- We cannot say today what our root has signed.

## What to do

- Keep the root in a [cloud key](learn/choosing-where-a-root-lives.mdx) with a copy in a second region (built for AWS KMS, never run against the real service<span data-until="next-release">; not in 0.2.0</span>).
- Or keep it on two [root cards](how-it-works/index.mdx#root-card) (works today, in part).
- Or in a locked file, with a risk: a copy leaves no trace (not built yet).

ritueel can make a company's root on two root cards and renew it each year, tried with test keys only. It signs intermediates under it, tried on simulated cards only<span data-until="next-release">; 0.2.0 signs none</span>.

## What not to do

- The root inside Vault or OpenBao: it can be copied, and it is in reach every day.
- One card alone: no second key.

## What ritueel does for you

ritueel plans each [ceremony](glossary.md), the rare use of the root, and a person confirms it. It makes the root, renews it and signs intermediates. HSMs and AWS Private CA roots are not covered.

---

### Next to what you already run

| Tool | Answers |
|---|---|
| YubiKey, cloud key | Where the key is kept. |
| <span class="nb">Vault, OpenBao, step-ca</span><br><span class="nb">AWS Private CA</span> | Who issues certificates every day. |
| Script, wiki page | How it was done. |
| ritueel (partly built) | The rare root ceremony, checked and recorded. |

Aim: in three years, another person repeats the ceremony, and the history will show what was signed.

---

**ritueel: a command-line program for root keys. In test; version 0.2.0 is an unsigned pre-release.**

Built today: [the list of commands](reference/commands.md).

**[Make a certificate root](guides/company-root-on-two-cards.md)** on GitHub · [Install ritueel](install.md) · [See a ceremony in pictures](how-it-works/index.mdx#sign-an-intermediate)

## Read next

- [What is a root?](learn/what-is-a-root.mdx)
- [Private PKI](learn/chain-private-pki.md)
- [How a KMS key works](learn/how-a-kms-key-works.md)

[Status of this case](/status/#case-1) · [All cases](/)
