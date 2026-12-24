# How does SSH decide which key may log in?

SSH has two ways. A host keeps a list of keys, or it trusts a certificate authority (CA). The list is fine for one person and a few machines. A team needs the CA. This page assumes the [basics](what-is-a-root.mdx#keys-from-zero).

## Raw keys

Each host keeps a file of the public keys that may log in (`authorized_keys`). Each user keeps a file of the hosts they have seen (`known_hosts`). Ten people and a hundred hosts make a thousand lines to keep right.

## An SSH CA

The CA key signs a short statement. It says that this public key belongs to this user or host, with these names, between these times. That statement is an SSH certificate. A host trusts the public key of the CA once, and then accepts every user certificate that the CA signed.

| | Raw keys | SSH CA |
|---|---|---|
| What a host trusts | Each key, one by one. | One CA public key. |
| Joining | Add a line on every host. | The CA signs a certificate; hosts change nothing. |
| Leaving | Remove a line on every host. | Let the certificate expire, which can take minutes. |
| Expiry | None. | In the certificate. |
| Names | None. | The certificate says which accounts it allows. |
| Revocation | Delete the key on every host. | A list of revoked keys on each host, or short lifetimes. |
| First connection to a host | A guess. | No guess, if the host has a certificate too. |

## Who holds the keys

An SSH CA key signs certificates directly, and there is normally no intermediate. So where the CA key lives matters even more.

| Key | Held by | Lives in |
|---|---|---|
| Daily CA keys, for users and for hosts | The system that issues the certificates | A cloud key service or a card |
| Break-glass CA key, for emergencies | You, offline like a root | Two root cards or a cloud key |
| Your own login key | You | A card, or an SSH agent |

Hosts hold the public key of the CA itself. So a new CA key means a change on every host. A signed list of CA keys makes that one change to a list.

## Where ritueel fits

In the design, ritueel holds the break-glass CA key and builds the signed [list of CA keys](../reference/ssh-ca-key-list.md). Your own pipeline publishes the list. Neither is built yet. The daily CA keys stay with the system that issues. [sluis](https://sluis.id/integrations/ssh/) describes one design for that, also not built yet.

For your own login, you can use [SSH with a key on a card](../guides/openpgp-ssh-authentication.md) today.

## Sources

[The SSH CA key list](../reference/ssh-ca-key-list.md) and [built so far](../reference/cli.md#built-so-far). The sluis page: read 2026-12-25.

Checked against the repository: 2026-12-25.
