# 0024 — ritueel also signs a plain request for an intermediate, within limits that the person sets

**Status:** Accepted
**Date:** 2026-12-30

## Decision

1. ritueel signs requests for intermediates. It never makes or holds their keys. The action is called "Sign an intermediate".
2. A plain request is a PKCS#10 file for an X.509 intermediate with no proof file beside it. ritueel accepts one when the wanted file of that service says so. This replaces rule 10 of [record 0011](0011-publishing-and-what-to-do-after-a-ceremony.md). An OpenPGP subkey and an SSH CA key always need their proof.
3. The person sets the limits in ritueel: the names that the service may sign for, at least one, and servers, clients or both. The wanted file holds them. This amends rules 30 and 47 of [record 0006](0006-bundle-history-and-trust-files.md) for plain requests.
4. ritueel writes these limits into the certificate, in the profile of the [hand-off contract](/reference/hand-off-contract/#what-is-issued): no further intermediate below it, 13 months, and no IP addresses unless the person lists a range.
5. From the request ritueel takes the subject and the public key, unchanged. What else the request asks for is shown beside what ritueel will write, and is not copied.
6. ritueel refuses a plain request that itself holds limits (name constraints or an extended key usage) other than the person set, or that says it is not for a CA. A name of the service itself in the request is no limit: it is shown and left out.
7. The rest of the contract's form holds. ritueel refuses another key type than P-384, a signature that is wrong or not made with SHA-384, a challenge password, an empty or malformed subject, and the name or the key of a root of the bundle.
8. A proof file that is there is always judged. When it fails, the request is refused and never read as a plain one. For a service whose wanted file does not allow plain requests, a missing proof is a refusal, as before.
9. For a plain request, ritueel says before the yes: "ritueel cannot check where this key lives." The ceremony record says that nothing proved it, and lists those checks as not run. This amends rule 18 of [record 0005](0005-a-ceremony-and-where-it-runs.md), and rule 7 of [record 0002](0002-where-a-key-lives.md): the list of allowed key stores does not apply, because the request names none.
10. Before the root signs, ritueel shows the fingerprint of the key in the request, and the person compares it with the one that the service shows. A "no" ends the goal and signs nothing.
11. ritueel treats the key as one that can be copied. It signs for the same key for at most three years after the first certificate (record 0002, rule 15).
12. The answer to a plain request is the certificate alone, with no result file. ritueel then shows how to install it in OpenBao or cert-manager. The root certificate comes from the root's own files.
13. cert-manager and OpenBao may hold an intermediate in this way. Where a system such as sluis issues every day and proves where its key lives, that stays the recommended way, and cert-manager gets its certificates from it. This replaces rule 9 of record 0011.
14. A plain request is not a message of version 1 of the contract. That version, its codes and its test vectors stay. The page of the contract gets a part of its own for plain requests, with vectors. Only there, two of its statements do not hold: that the certifier issues exactly what was asked, and that a request without a proof file is `malformed`.
15. No screen, guide or page says that ritueel works with OpenBao or cert-manager before the whole way passed a test with the real program. Then it names the version and the day.

## Why

A person who wants their own certificate root may run OpenBao or cert-manager, and not a system that speaks the contract. Refused, they need another tool for the root, or keep the root in the same program that issues every day.

These programs cannot state the limits in the way the contract asks. OpenBao puts at most the CA mark and its own names into a request ([the notes](../research/after-the-ceremony-consumers-2026-11-11.md), and its source, read on 2026-12-30). So somebody else has to say them, and the person with the root is the one who decides.

A certificate without limits would let a stolen key sign for every name. The limits and the end date are the protection that does not depend on where the key lives.

A challenge password is a secret, and a request stays in the bundle for ever. P-384 stays the one key type, so that there is one path to test (record 0006, rule 48).

Proposal: [#238](https://github.com/opwerm/ritueel/issues/238).

## What it costs

- A key in a cluster Secret or in OpenBao's storage can be copied without a trace, by whoever may read it there. Nothing in ritueel can see that.
- A stolen key signs for the allowed names until its certificate ends, up to 13 months. ritueel can revoke the certificate, but most programs do not read the revocation list of a root. To stop it sooner, the root must be replaced.
- cert-manager does not renew this certificate by itself. Each year a person signs again and installs again.
- The limits help only where a program checks them, and a person can set them too wide.
- The equal fingerprint shows that the request came from this service. It does not show where the key lives. A service that shows no fingerprint needs a command on its side.
- A person who makes the request with `openssl` must ask for P-384 and SHA-384.
- A second way into the root must be tested. The plan and the ceremony record need a new version, and version 0.2.0 refuses a history with it.

## Roads not taken

- **Only requests with a proof.** Every intermediate has a known place, but people with OpenBao or cert-manager go without ritueel.
- **The person writes the proof file for the service.** No second kind of request, but a proof that somebody typed proves nothing and looks like one.
- **The limits only from the request.** ritueel would still issue exactly what was asked, but OpenBao cannot ask.
- **Sign without limits and warn.** Every program accepts such a certificate, but one stolen key could then sign for any name.
- **Fill in only what the request leaves out.** Fewer refusals, but nobody could say afterwards who set which limit.
- **Refuse a plain request that asks for anything.** The simplest rule, but cert-manager writes a key usage into its requests by itself.
- **Accept RSA and P-256 too.** Fewer refusals, but each type is one more path to test, and rule 48 of record 0006 has one.
- **Version 2 of the contract, with a proof that may be missing.** One format, but every system that speaks the contract would have to read both versions for 24 months and gain nothing.
- **ritueel makes the key and hands it over.** No request to explain, but the key would travel, and rule 2 of record 0002 forbids that.
- **A shorter life than 13 months.** A stolen key would end sooner, but a person would need the root more than once a year.

## Not yet proven or only proposed

- **Not yet proven.** Signing any intermediate. ritueel can check a request that has a proof, and signs none yet ([#1](https://github.com/opwerm/ritueel/issues/1)).
- **Not yet proven.** That OpenBao and cert-manager make a request that ritueel takes, install the answer, and work below a certificate with these limits ([#1](https://github.com/opwerm/ritueel/issues/1)).
- **Proposed.** The names of the new members in the wanted file, the plan and the record, and one new version of the record together with rule 8 of [record 0018](0018-ritueel-is-used-wholly-in-its-app-or-on-the-command-line.md) ([#2](https://github.com/opwerm/ritueel/issues/2)).
- **Proposed.** Instructions for other programs, such as Vault, step-ca and AWS Private CA. The rules would be the same ([#11](https://github.com/opwerm/ritueel/issues/11)).
