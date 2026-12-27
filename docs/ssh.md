# We log in to our servers with SSH.

## The pain

- A copied key file would open our servers, and we would not know.
- When someone leaves, we must remove their key from every host.
- Replacing our SSH CA key means a visit to every host.

## What to do

- Today: [log in with a key on your card](guides/openpgp-ssh-authentication.md). Or use 1Password with its SSH agent.
- Use an [SSH CA](learn/chain-ssh.md): a person joins or leaves without a change on every host.
- Keep the daily SSH CA key in the system that issues certificates.
- Keep the break-glass (emergency) SSH CA key in a [cloud key](learn/choosing-where-a-root-lives.mdx) (ritueel support planned, [M4](roadmap.md)). Or keep it on two [root cards](how-it-works/index.mdx#root-card) (ritueel support planned, [M6](roadmap.md)).

M4 and M6 are milestones on the [roadmap](roadmap.md).

## What not to do

- A break-glass key in a file, Vault or OpenBao: it can be copied.
- One card alone: no second key.
- A plain key file for your own login: a copy takes your key.

## What ritueel does for you

ritueel will keep a signed list of the CA keys your hosts trust. It will also plan each use of the break-glass key. It does not issue SSH certificates.

---

**ritueel: a command-line program for root keys. In test; its first version, 0.1.0, is an unsigned pre-release.**

Built today: [the list of commands](reference/cli.md#built-so-far).

**[Use a key on your card today](guides/openpgp-ssh-authentication.md)**

## Read next

- [The SSH chain](learn/chain-ssh.md)
- [Revoke](learn/revoke.md)
- [How sluis will issue SSH certificates](https://sluis.id/integrations/ssh/)

[Status of this case](/status/#case-4) · [All cases](/)
