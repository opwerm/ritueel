# 0032 — A cloud account of one person has the roles of a company's, and the role that makes a signing key signs with it once

**Status:** Accepted
**Date:** 2026-12-30

## Decision

1. A cloud account that one person owns has the same roles as a company's account. A certificate root and the main key of a GPG key for software need the four roles of rule 5 of [record 0004](0004-the-cloud-root.md). They are the admin role, the ceremony role, the break-glass principal and the deletion principal. This adds to that rule.
2. The person makes the roles once, before the first key, and may hold all of them. ritueel takes only the admin role and the ceremony role.
3. A signing key in the cloud has a signing role of its own. Only the one workflow of rule 10 of [record 0009](0009-release-keys-and-the-keyring.md) can take it, and no person. The admin role of its account makes the key, and the deletion principal of that account may schedule its deletion.
4. The admin role signs with a new signing key once, in the sitting that makes it: the back-signature for each active main key ([the contract](/reference/hand-off-contract/#openpgp-subkey)). Then ritueel writes the key policy that names the signing role as the only signer and reads it back. Only after that the main key signs for the signing key. The admin role still never signs with a root key or a main key. This amends rule 10 of record 0009.
5. A person's own GPG main key in a cloud key service is not part of this record. It needs a record of its own ([record 0008](0008-a-persons-own-key.md), rule 8).

## Why

Proposal: [#260](https://github.com/opwerm/ritueel/issues/260).

Record 0019 says that a person's own account needs its roles written down before a root lives there. One person can take any role in such an account, so four roles look like a company's matter. They are not. The key policy that ritueel writes names all four, and the checks read that policy. One text and one set of checks serve both kinds of account.

With one person the roles keep the acts apart, and not people. A session that makes a key cannot sign with a root. A session that signs cannot change a key policy. Deleting a root key stays an act with a role of its own.

A signing key signs once before any main key can sign for it. Its back-signature says that it agrees to belong to that main key, and the contract binds no signing key without one. The workflow is the only signer of the key, and the app cannot start a workflow. So the role that makes the key signs this one thing. The admin role makes the replica of a root in the same way, before the final policy (record 0004, rule 5). The person makes the key and has it signed for in one sitting.

Whoever may write a key policy can make themselves a signer at any time. So rule 4 gives the admin role no new power. It uses that power once, in a ceremony, and the audit trail of the account shows it.

## What it costs

- A person makes four roles, and one more for each signing key, before ritueel can make a key. ritueel makes no role ([record 0001](0001-what-ritueel-is.md), rule 12).
- ritueel cannot see who may take a role. In an account of one person, the sign-in to the account guards every key in it.
- That only the workflow can take the signing role is the person's to check.
- For some seconds after its birth, a signing key has the admin role as its signer. ritueel cannot see what was signed in that time.
- The key policy of a signing key is written twice. Both writes need a test on a real account.

## Roads not taken

- **Two roles in a person's own account, one that makes and one that signs.** Less to set up, but a second text of the key policy and a second set of checks, and the role that ritueel takes in every sitting could delete a root key.
- **ritueel makes the roles.** Nothing to prepare, but ritueel would decide who can sign, and rule 12 of record 0001 keeps that with the holder.
- **The workflow makes the back-signature.** Only one principal ever signs with the key, but the sitting stops for a run of the workflow, and the app cannot start one.
- **A second role that signs only back-signatures.** The admin role never signs, but the service cannot tell a back-signature from any other digest, so it is a second signer under another name.

## Not yet proven or only proposed

- **Not yet proven.** All of it. No code makes or uses a cloud key, and what a key policy really refuses waits for a run on a real account ([#4](https://github.com/opwerm/ritueel/issues/4)).
- **Proposed.** `ritueel.yaml` also names the break-glass principal and the deletion principal, because the key policy names all four roles ([#4](https://github.com/opwerm/ritueel/issues/4)).
- **Proposed.** The guide gives one text that makes the roles under fixed names, and the app proposes these names. A wanted file may name others ([#4](https://github.com/opwerm/ritueel/issues/4)).
- **Proposed.** A signing key in the cloud is a single key with no replica and no break-glass principal. When its Region is lost, a new signing key is made and signed for ([#4](https://github.com/opwerm/ritueel/issues/4)).
- **Proposed.** A main key may be made after the signing key. Then ritueel writes the first key policy again, in a ceremony. The admin role makes the new back-signature, and ritueel writes the final policy again. The plan names both writes ([#5](https://github.com/opwerm/ritueel/issues/5)).
