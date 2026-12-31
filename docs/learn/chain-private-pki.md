# What is a private PKI?

A private PKI is a certificate chain that you run from end to end. No browser includes your root, so you put it in every trust store that needs it. In exchange, you decide everything else. This page assumes the [basics](what-is-a-root.mdx#keys-from-zero) and [the custody chain](what-is-a-root.mdx#the-custody-chain).

## The chain

| Key | Held by | Lives in | Authority came from |
|---|---|---|---|
| Root | You, the owner | Two cards in two places, or a cloud key with a replica | Signed by itself; extended at each yearly ceremony |
| Intermediate, one per environment | The system that issues for that environment | A cloud key service or a card, close to the system | A certificate signed by the root at a ceremony |
| Leaf, the certificate of a workload or a host | The workload or the host | Its memory or its disk | Issued automatically by the intermediate |

## Why one intermediate per environment

A break in one environment must not reach the others. With its own intermediate, a stolen staging key can sign for staging and for nothing else. That holds only if the intermediate is *limited*.

**Name constraints** set the limit. The certificate of the intermediate lists the names it may issue for, such as everything under `staging.example.com`. A client that follows the constraint rejects any other name, even if the signature is valid.

**Clients differ, so test yours.** We tested two clients with a throwaway root. Its intermediate permitted the DNS name `example.test` and the addresses `10.0.0.0/8`. A SAN (subject alternative name) is the field that holds the names of a certificate.

| Client | A name outside the constraint | Only a common name, no SAN | Common name `evil.com` and a permitted SAN | An email SAN, with no email constraint |
|---|---|---|---|---|
| Go 1.27 `crypto/x509` | Rejected | **Accepted** | Accepted | Accepted |
| OpenSSL 3.5 `verify` | Rejected | Rejected | Accepted | Accepted |

What follows:

- **Constrain both DNS names and addresses, and always issue with a SAN.** A kind of name that you do not constrain is open.
- **IPv4 and IPv6 addresses are one kind of name.** An intermediate that permits only IPv4 ranges permits no IPv6 address. Go 1.27, OpenSSL 3.5 and OpenSSL 3.6 read it so (2026-12-27).
- **A constraint is only as good as each client.** A client that reads only the common name can be led past it.
- **Set two more limits.** The intermediate should not be able to certify another CA. One for servers should not be able to sign client certificates.

In the design, ritueel puts name constraints on every intermediate it signs, and no setting switches this off.

## Distributing your root

Making the root is the easy part. The hard part is to get it everywhere it is needed, and to get it out again.

| Where it must be | How it usually gets there |
|---|---|
| Debian and Ubuntu | A PEM file named `.crt` in `/usr/local/share/ca-certificates`, then `update-ca-certificates`. |
| Systems with p11-kit | `trust anchor /path/to/root.crt`. |
| Firefox | The enterprise policy `Certificates.Install`, or `ImportEnterpriseRoots` to read the system store. |
| Android | Apps that target API 24 or later ignore user-added roots, unless their network security config opts in. |
| iOS | Install a profile, then enable full trust for the root. Device management trusts it automatically. |
| Windows | `certutil -addstore Root file`, or group policy. |
| Java, Python, Node, Go with its own pool, and container images | A file the application is told to use, or a layer of the base image that is rebuilt when the root changes. |

Check these commands and policies for your versions.

A change of root takes as long as the slowest client. So the old and the new root stay trusted together for a time ([changing from one root to another](transitions.md)). Every client you forgot is a client that breaks.

## Revocation

Short lifetimes make most revocation unnecessary. A leaf that lives for days is gone before anyone could revoke it. For an intermediate, the root signs a certificate revocation list (CRL) that names it. See [revoke](revoke.md).

## Where ritueel fits

ritueel is for the root: the ceremonies that give each intermediate its certificate, and the files that carry the root to the clients. Those files are a *CA bundle*, the list of current roots, and a signed *root list* for systems that update themselves.

Another system holds the intermediate and issues the leaves. It meets ritueel through the [hand-off contract](../reference/hand-off-contract.md).

## Not built yet

- Renewing or revoking an intermediate.
- Changing from one root to another.

Built, with limits: root keys on two root cards, tried with test keys only. Signing an intermediate, tried on simulated cards only<span data-until="next-release">, not in 0.2.0</span>. A root key in AWS KMS, never run against the real service<span data-until="next-release">, not in 0.2.0</span>.

## Sources

- Client table: measured 2026-11-01 with a throwaway root, Go 1.27 and OpenSSL 3.5.
- Distribution table: the vendors' documentation, read 2026-11-01.
- Name constraints in ritueel: [the policy](../reference/bundle.md#ritueelyaml) and [what the certifier checks](../reference/hand-off-contract.md#what-the-certifier-checks).
- What is built: [built so far](../reference/cli.md#built-so-far).

Checked against the repository: 2026-12-25.
