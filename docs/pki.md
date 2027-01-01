# We run our company's private CA.

## The pain

- We renew certificates once a year and must find out again how.
- We cannot say today what our root has signed.

## What to do

- Keep the root in a [cloud key](learn/choosing-where-a-root-lives.mdx) with a copy in a second region (ritueel support comes with the next version, [M4](roadmap.md)).
- Or keep it on two [root cards](how-it-works/index.mdx#root-card) (ritueel support partly built, [M6](roadmap.md)).

M4 and M6 are milestones on the [roadmap](roadmap.md). ritueel can make a company's root on two root cards, proven with test keys only. It can also renew that root each year, proven the same way. Today it cannot certify anything under it. Signing intermediates comes with the next version, with test keys only.

## What not to do

- A real root in a key file, Vault or OpenBao: it can be copied.
- One card alone: no second key.

## What ritueel does for you

ritueel plans each [ceremony](glossary.md), the rare use of the root, and a person confirms it. Intermediates come with the next version; revoking their certificates is not built. HSMs and AWS Private CA roots are not covered.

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

Built today: [the list of commands](reference/cli.md#built-so-far).

**[See a ceremony in pictures](how-it-works/index.mdx#sign-an-intermediate)**

## Read next

- [What is a root?](learn/what-is-a-root.mdx)
- [Private PKI](learn/chain-private-pki.md)
- [How a KMS key works](learn/how-a-kms-key-works.md)

[Status of this case](/status/#case-1) · [All cases](/)
