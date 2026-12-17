# We run our company's private CA.

## The pain

- We renew certificates once a year and must find out again how.
- We cannot say today what our root has signed.

## What to do

- Keep the root in a [cloud key](learn/how-a-kms-key-works.md) with a copy in a second region (ritueel support planned, [M4](roadmap.md)).
- Or keep it on two [root cards](how-it-works/cards.mdx#root-card) (ritueel support planned, [M6](roadmap.md)).

M4 and M6 are milestones on the [roadmap](roadmap.md).

## What not to do

- A real root in a [key file](learn/a-key-in-a-file.mdx), Vault or OpenBao: it can be copied.
- One card alone: no second key.

## What ritueel does for you

ritueel will plan each [ceremony](glossary.md); a person confirms it. HSMs and AWS Private CA roots are not covered.

---

### Next to what you already run

| Tool | Answers |
|---|---|
| YubiKey, cloud key | Where the key is kept. |
| <span class="nb">Vault, OpenBao, step-ca</span><br><span class="nb">AWS Private CA</span> | Who issues certificates every day. |
| Script, wiki page | How it was done. |
| ritueel (planned) | The rare root ceremony, checked and recorded. |

Aim: in three years, another person repeats the ceremony, and the history will show what was signed.

---

**ritueel: a command-line program for root keys. Design phase, no release yet.**

Built today: [the list of commands](reference/cli.md#built-so-far).

**[See a ceremony in pictures](how-it-works/index.mdx#sign-an-intermediate)**

## Read next

- [Private PKI](learn/chain-private-pki.md)
- [How a KMS key works](learn/how-a-kms-key-works.md)
- [How a YubiKey holds keys](learn/how-a-yubikey-holds-keys.mdx)

[Status of this case](/status/#case-1) · [All cases](/)
