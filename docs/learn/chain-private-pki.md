# What is a private PKI?

A private PKI is a chain you run end to end. Nobody includes your root in a browser. You put it in every trust store that needs it. In exchange you decide everything else.

This page assumes the [basics](what-is-a-root.mdx#keys-from-zero) and [the custody chain](custody-chain.md).

## The chain

| Link | Key | Held by | Lives in | Authority came from |
|---|---|---|---|---|
| Root | Your root key. | You, the holder. | Two cards in two places, or a cloud key with a replica. | Self-signed at the first ceremony; extended at each yearly ceremony. |
| Intermediate | One per environment: production, staging, development, perhaps one per region or team. | The system that issues for that environment. | A cloud key service or a card, close to the system. | A certificate signed by the root at a ceremony, renewed by re-signing. |
| Leaf | A workload or host certificate. | The workload or host. | Its memory or its disk. | Issued automatically by the intermediate. |

## Why one intermediate per environment

A break in one environment should not reach the others. If staging has its own intermediate, a leaked staging key can sign certificates for staging and for nothing else. That only holds if the intermediate is *limited*.

**Name constraints** are how an intermediate is limited. The intermediate's certificate says which names it may issue for, for example only `*.staging.example.com` and a range of addresses. A client that follows the constraint rejects a certificate for any other name, even if the signature is valid.

**Clients differ, so test them.** This table shows two clients tested with a throwaway root whose intermediate permitted DNS `example.test` and the addresses `10.0.0.0/8`. SAN means subject alternative name.

| Client | A name outside the constraint | A leaf with only a common name, no SAN | A common name `evil.com` plus an in-scope SAN | An email SAN, with no email constraint |
|---|---|---|---|---|
| Go 1.27 `crypto/x509` | Rejected | **Accepted** | Accepted | Accepted |
| OpenSSL 3.5 `verify` | Rejected | Rejected | Accepted | Accepted |

What follows:

- **Constrain DNS and IP, and always issue with SANs.** A name type you do not constrain is open. A client that reads only the common name can be led past a constraint.
- **A constrained root is still a root.** If its key leaks, the constraint is only as good as each client's enforcement.
- **The constraint is set at the ceremony.** In the design, ritueel's policy requires name constraints on every X.509 intermediate that it signs at a [ceremony](../glossary.md). No policy can switch this off ([the policy](../reference/bundle.md#ritueelyaml)). ritueel refuses a request that is wider than the allowed hosts. A delegation may declare one permitted DNS zone. In the design, ritueel writes that zone into the intermediate certificate as a name constraint. Excluded DNS subtrees and excluded IP ranges are not decided. The one exception is that a request may exclude every IP address ([the contract](../reference/hand-off-contract.md#what-the-certifier-checks)).

Other limits worth setting: a path length of zero below the intermediate, and extended key usage so that a server-authentication intermediate cannot sign client certificates.

## Distributing your root

The hard part of a private PKI is not making the root. The hard part is getting it everywhere it is needed, and getting it out again.

| Where it must be | How it usually gets there |
|---|---|
| Debian and Ubuntu | A PEM file named `.crt` in `/usr/local/share/ca-certificates`, then `update-ca-certificates`. |
| Systems with p11-kit | `trust anchor /path/to/root.crt`. |
| Firefox | The enterprise policy `Certificates.Install`, or `ImportEnterpriseRoots` to read the system store. |
| Android | Apps that target API 24 or later ignore user-added roots unless their network security config opts in. |
| iOS | Install a profile, then enable full trust for the root; device management trusts it automatically. |
| Windows | `certutil -addstore Root file`, or group policy. |
| Application stores (Java, Python, Node, Go with a custom pool) and container images | A file the application is told to use, or a layer baked into the base image and rebuilt when the root changes. |
| Systems that update their own trust | A signed root list that they verify. |

Check these commands and policies for your versions.

In the design, ritueel builds what outsiders install: a *CA bundle* of the current roots, and a signed *root list* for systems that update themselves. A root change takes as long as the slowest client. So [moving from one root to another](transitions.md) needs an overlap, a time when both roots stay trusted. And every client you forgot is a client that breaks.

## Revocation

Short-lived leaf certificates make most revocation unnecessary. A leaf that lives for days is gone before anyone could revoke it. For an intermediate, the root signs a certificate revocation list (CRL) that lists it. See [revoke](revoke.md).

## Where ritueel fits

ritueel is for the first row of the chain table: the root. It is for the ceremonies that give each intermediate its certificate, and the CA bundle and lists that carry the root to the clients. Much is not built yet: see [Not built yet](#not-built-yet).

The system that holds an intermediate and issues the leaves is a different product. It meets ritueel through the [hand-off contract](../reference/hand-off-contract.md).

## Not built yet

- Cards and cloud keys as root keys.
- Signing an intermediate from a request.
- The CA bundle and root list of a root that is not a test root.
- The CRL of the root, and revoking.
- Moving from one root to another.

## Sources

- Client table: measured 2026-11-01, throwaway root, Go 1.27 and OpenSSL 3.5.
- Distribution table: vendors' documentation, read 2026-11-01.
- Permitted DNS zone: [record 0006](../decisions/0006-bundle-history-and-trust-files.md), rule 30, with M2.
- Built: [built so far](../reference/cli.md#built-so-far) and [roadmap](../roadmap.md).

Checked against the repository: 2026-12-17.
