---
title: The cloud root in AWS KMS
description: What the holder provides for a KMS root, the ritueel.yaml block, the keys ritueel makes or adopts, the key policy and its checks.
sidebar:
  order: 10
---

*Partly built, and never run against the real AWS KMS: every test uses a made-up service. Do not trust it with a root that you need yet. Built for a company's root: `apply` makes the keys and the root, renews it each year, and signs [an intermediate](/reference/ceremony-record/#an-intermediate) with the CRL of the root; `check history`, `status` and `close` know it. Not built: [the adoption of a key that exists](#adopting-an-existing-key), the key `ssh-break-glass`, the restore drill, and a template of `ritueel new`. This is the page that [record 0004](../decisions/0004-the-cloud-root.md) leaves for the details of the `aws-kms` store; the code is [issue #12](https://github.com/truvity/ritueel/issues/12), in M4. The custody model is in that record: an account the holder chooses, with one key for each kind of root the bundle uses, and a multi-Region replica that is never counted as a second key.*

A KMS key has no attestation. The evidence that it is the root it should be is the key itself and its policy, read from the service every time; its audit trail is the holder's to watch ([principle 4](/principles/)). This page says what ritueel creates or adopts, what it reads, and what makes it refuse.

## What the holder provides

Before the first `apply`, with the holder's own infrastructure tools ([Prepare the cloud root](/guides/prepare-the-cloud-root/)):

| Part | What it is |
|---|---|
| The root account | The AWS account the holder chooses for the root's keys. ritueel records it and checks each key, its policy and its replica; it does not rule on what else is there. Keep only keys that are used in ceremonies in it, and run no workload. |
| The admin role | Creates the keys and reads them. It replicates only before the policy that refuses replicas is in force, or through the break-glass principal. It may cancel a scheduled deletion. It can never `kms:Sign`. |
| The ceremony role | The principal that may `kms:Sign` with a root key at a ceremony, and the only one that may sign anything new. ritueel asks for no particular sign-in to assume it ([record 0004](../decisions/0004-the-cloud-root.md)); how it is assumed is the holder's. |
| The break-glass principal | The one principal that may still replicate a key or move its primary Region, for example after the loss of a Region. It is created like the admin role and is never named after a person. Using it is a manual, logged act ([record 0004](../decisions/0004-the-cloud-root.md)). It can never `kms:Sign`. |
| The deletion principal | The one principal that may schedule the deletion of a key ([record 0004](../decisions/0004-the-cloud-root.md), rule 14). It is not the admin role, it may do nothing else, and it can never `kms:Sign`. It schedules a deletion with a waiting period of 30 days, the most that AWS allows and its default. |
| The keys | Optional. An existing key that ritueel [adopts](/reference/kms-root/#adopting-an-existing-key), with its alias and policy owned by the holder's own infrastructure code. Without one, ritueel creates the keys. |
| Controls around them | Optional and the holder's: an alarm on every `Sign`, an alarm on scheduling a deletion and on disabling a key, retention of the audit trail. The guide teaches them; ritueel does not create or check them. |

One person may be able to assume the admin and the ceremony role ([record 0004](../decisions/0004-the-cloud-root.md)). The roles separate the acts (creating, signing) so that each is a decision and leaves its own trail.

## `ritueel.yaml`

An optional block, required when a root key's key store is `aws-kms`. An unknown member is an error.

```yaml
aws_kms:
  account: "123456789012"
  region: eu-west-1
  replica_region: eu-central-1
  admin_role: arn:aws:iam::123456789012:role/ritueel-admin
  ceremony_role: arn:aws:iam::123456789012:role/ritueel-ceremony
  break_glass_role: arn:aws:iam::123456789012:role/ritueel-break-glass
  deletion_role: arn:aws:iam::123456789012:role/ritueel-deletion
```

| Member | Meaning |
|---|---|
| `account` | The root account's 12-digit id. Every ARN ritueel reads or writes must carry it. |
| `region`, `replica_region` | The Region of the primary keys, and the one Region of the replicas. They differ. |
| `admin_role`, `ceremony_role` | The two roles that ritueel takes, by ARN, in `account`. |
| `break_glass_role`, `deletion_role` | The two principals that ritueel never takes, as roles, by ARN, in `account`. The key policy names them. They stand together. The block is valid without them, and no key can be made then. |

The four are different roles. A role name is unique in its account whatever its path and its letter case, so two roles that differ only there are one.

A company's root in AWS KMS also needs its entry in `root_keys`: one entry, with a label and the store, and no card.

```yaml
root_keys:
  - {label: A, store: aws-kms}
```

Credentials come from the caller's standard chain ([record 0004](../decisions/0004-the-cloud-root.md)). ritueel works in a session of the admin role to create and read, and in one of the ceremony role to sign. It takes no role itself and does not sign the person in: your AWS profiles give it the two sessions.

| Flag of `apply` | The session |
|---|---|
| `--admin-profile NAME` | The AWS profile of the admin role. Needed for the birth, and refused in every other ceremony of a root. |
| `--ceremony-profile NAME` | The AWS profile of the ceremony role. Without it, the standard chain gives the session. |

ritueel keeps, prints and stores no credential. It checks that each session is of the role that it should be, in `account` (check 9 for the ceremony role). It refuses a setting that sends the calls to another address than that of AWS (`kms-address`): the variables `AWS_ENDPOINT_URL`, `AWS_ENDPOINT_URL_KMS` and `AWS_ENDPOINT_URL_STS`, and `endpoint_url` in the profile. It does not see a proxy or a false certificate authority on the computer, and it does not check the address of the sign-in service of AWS. The `aws_kms` block is added to the schema of [the bundle](/reference/bundle/#ritueelyaml) with the store; it is additive, so `version` stays `1`.

This page is about a root key. A key in AWS KMS that signs releases is not one: it has [an entry and roles of its own](/reference/bundle/#a-signing-key-in-aws-kms).

## What ritueel creates

At the first `apply`, and at an `apply` that adds a root key in `aws-kms`, for each key, one for each kind of root the bundle uses (`x509-root`, `openpgp-primary`, `ssh-break-glass`), under the admin role. Built is the first `apply` of a company's root, with `x509-root` and `openpgp-primary`, or `x509-root` alone for a [certificate root](/reference/ceremony-record/#a-certificate-root):

| Property | Value |
|---|---|
| Key spec, usage | `ECC_NIST_P384`, `SIGN_VERIFY`. Only SHA-384 digests are signed ([record 0004](../decisions/0004-the-cloud-root.md)). |
| Origin | `AWS_KMS`: the key is born in the service. Imported key material is refused. |
| Multi-Region | A primary in `region`, and a replica in `replica_region`, made with `ReplicateKey`. |
| Key policy | The one below, rendered from `ritueel.yaml`, on the primary and, separately, on the replica: AWS does not share a key policy between the keys of a multi-Region set. |
| Tags | `ritueel:root` (the label), `ritueel:purpose` (`x509-root`, `openpgp-primary` or `ssh-break-glass`), and `ritueel:openpgp-created`, the OpenPGP creation time of the key as `YYYY-MM-DDThh:mm:ssZ` ([record 0006](../decisions/0006-bundle-history-and-trust-files.md)). |
| Alias | None on a key ritueel creates. An adopted key may carry one. An alias is a pointer that anyone with the right permission can move; the ARN is the identity. |
| Deletion | ritueel never schedules the deletion of a key. |

### The order of a birth

The final policy refuses new replicas to everyone but the break-glass principal, and AWS does not copy a policy to a replica. So the admin role makes each key in this order. The break-glass principal has no part in it.

1. ritueel looks at both sessions. A wrong or an expired one costs no key.
2. It makes the key with a first policy. Nobody can sign under it, and the admin role may replicate to `replica_region` and to no other Region.
3. It makes the replica, with the final policy from its first moment.
4. It writes the final policy on the key.
5. It reads everything back from both Regions.

After the last key, the session of the ceremony role runs the nine checks on each key. Nothing is signed while one of them refuses or could not run. A check that could not run is tried again for about 30 seconds, because the service may show a new policy to one role later than to another. A check that refused is not tried again.

The birth journal gets [four lines for each key](/reference/ceremony-record/#the-lines-of-a-cloud-key), each before the next call to the service: that a key is asked for, its ARN, the ARN of its replica, and its public key.

## Adopting an existing key

:::note[Proposed]
Four details on this page are proposed: that the identity of an adopted key is its ARN and not its alias; that ritueel never edits the policy of an adopted key; that the break-glass principal can never `kms:Sign`; and the check `kms-policy-replica` (3b) with its reason code.
:::

*Not built, and no agreed use of ritueel needs it. This section is the design, and how the holder would name the key is not in it.* A cloud root may be a key that already exists in the service ([record 0004](../decisions/0004-the-cloud-root.md)). The holder's own infrastructure code may own the key, its alias and its policy. ritueel then does not create the key. At the first `apply`, and at an `apply` that adds a root key, it:

1. reads the public key from the service;
2. reads the key policy and runs [the checks](/reference/kms-root/#the-checks) on it, the same checks as for a key it created;
3. fixes the OpenPGP creation time and records it in the bundle and in the certificate;
4. writes the certificate.

The identity of the key is its ARN, not its alias. ritueel reads the policy at every ceremony and never edits an adopted key's policy. An adopted key must be one born in the service: key material imported from outside is refused, as it is for a created key. A key that fails a check is refused with the check's reason code. The file `root.json` of the key says it was adopted ([`adopted`](/reference/bundle/#rootjson)).

## The key policy

The reference key policy: the same text for every key, with the role ARNs and the account filled in. A key that ritueel creates gets it; an adopted key's policy is the holder's, and is checked against the same rules. A role named here exists; a principal that does not is refused by AWS.

| Statement | Principal | Allows | Condition |
|---|---|---|---|
| Read | the admin role, the ceremony role | `DescribeKey`, `GetPublicKey`, `GetKeyPolicy`, `ListResourceTags`, `ListGrants` | none |
| Sign | the ceremony role only | `Sign` | `kms:SigningAlgorithm` is `ECDSA_SHA_384`; `kms:MessageType` is `DIGEST` |
| Manage | the admin role only | `PutKeyPolicy`, `TagResource`, `DisableKey`, `EnableKey` | none |
| Delete | the deletion principal only | `ScheduleKeyDeletion` | none |
| Cancel a deletion | the admin role | `CancelKeyDeletion` | none |
| Break glass | the break-glass principal only | `ReplicateKey`, `UpdatePrimaryRegion` | none |
| Deny replicas | every principal except the break-glass principal | `ReplicateKey`, `UpdatePrimaryRegion` | none |
| Deny grants | every principal | `CreateGrant`, `RetireGrant`, `RevokeGrant` | none |

`PutKeyPolicy` stays with the admin role because AWS refuses a policy that would lock out its own caller. `ScheduleKeyDeletion` is not the admin role's: only the deletion principal may call it, so that whoever creates and reads the keys cannot start the loss of a root key. The admin role may call `CancelKeyDeletion`, so that a scheduled deletion can be stopped during the waiting period. The policy refuses new replicas and moving the primary Region to everyone but the break-glass principal, so that an administrator cannot copy the key to a Region where no one watches; it allows digests only (the Sign row). The replicas are made before the refusal applies ([the order](/reference/kms-root/#the-order-of-a-birth)), or by the break-glass principal ([record 0004](../decisions/0004-the-cloud-root.md)). No statement names the account root, and none allows `Sign` to the admin role or the break-glass principal. The `kms:` condition keys are those of the KMS documentation (read 2026-11-02, [AWS KMS condition keys](https://docs.aws.amazon.com/kms/latest/developerguide/conditions-kms.html)). The digest of the policy text, as the service returns it, is `policy_sha256` in the ceremony record.

## The checks

Made at the first `apply` after the keys exist, and again, reading from the service, at every ceremony that signs with the root and at the restore drill ([issue #68](https://github.com/truvity/ritueel/issues/68)). A check that cannot run is `not-run`, and the ceremony stops. When the service denied a read, the outcome is `not-checked-access-denied`, and the ceremony stops too: a check that could not look has found nothing good. The message then says that the key policy or the role's own policy does not allow the read. Exit code 3 for each, except `kms-session` and `kms-address`, which are 4: the key store's side refuses ([exit codes](/reference/cli/#exit-codes)). After the attempt is written, a check that refuses stops the ceremony, and the exit code is 1.

| # | Check | Code |
|---|---|---|
| 1 | The ARN carries `account` and the expected Region; the key is enabled and not pending deletion. | `kms-account`, `kms-state` |
| 2 | Spec, usage and origin are as above; the key is a multi-Region primary; its `GetPublicKey` answer equals the public key in the bundle. | `kms-key-spec`, `kms-key-mismatch` |
| 3 | The statement that allows `Sign` to the ceremony role carries the two conditions. | `kms-policy-sign` |
| 3a | Every statement that allows `Sign`, directly or through `kms:*` or a wildcard action, names the ceremony role, with its two conditions. Any other principal (the break-glass principal included) is refused. A key that is shared through AWS Resource Access Manager has a second key policy, and is refused whatever that one says. This is the root's form of the contract's single-principal rule ([the contract](/reference/hand-off-contract/#what-the-certifier-checks)). | `extra-sign-principal` |
| 3b | A statement denies `ReplicateKey` and `UpdatePrimaryRegion` to every principal except the break-glass principal, and no other statement allows them to anyone else. | `kms-policy-replica` |
| 4 | No statement allows the admin role or the break-glass principal to sign, and none names the account root or a wildcard principal. | `kms-policy-admin` |
| 5 | The key has no grant. | `kms-grants` |
| 6 | The replica exists in `replica_region`, has the same public key, and passes checks 1 to 5 on its own policy. The key has no replica in any other Region. | `kms-replica` |
| 7 | For a key ritueel created, the tags are present and `ritueel:openpgp-created` equals the creation time in the bundle. For an adopted key, a tag is read when present and must equal the bundle's value; it is not required. | `kms-tags` |
| 8 | The policy is the one the last ceremony recorded. If its digest changed, the plan says so in words and shows both digests, and the person confirms the change as part of the plan; the ceremony record keeps both. | none |
| 9 | At a ceremony that signs: `sts get-caller-identity` names a session of the ceremony role, in `account`. A different role or an expired session stops the run, and the message says to take a session of the ceremony role again. | `kms-session` |

`AWS_RAM` is the name of that second policy. AWS Resource Access Manager writes it when the key is shared, and `PutKeyPolicy` cannot. AWS applies both policies together, so the second one can let another account sign while the first looks right. ritueel asks for it by name on the key and on the replica.

## Evidence files

Written at the first `apply` under `roots/<label>/attestation/`, one set for each key, named by purpose. They are public material.

| File | Holds |
|---|---|
| `<purpose>.policy.json` | The key policy exactly as `GetKeyPolicy` returned it, and the replica's as `<purpose>.replica-policy.json`. |
| `<purpose>.key.json` | One canonical JSON object ([the common rules](/reference/ceremony-record/#common-rules)): `key_arn`, `spec`, `usage`, `origin`, `multi_region`, `state`, `replica_arn`, the tags, `public_key_sha256` and `policy_sha256`. |
| `result.json` | The checks that ran and their results, the `role_session` (the assumed-role ARN and session name, never a credential), and `checked_at`. |

A later ceremony does not change these files. What it read is in its ceremony record, in the member [`cloud_root`](/reference/ceremony-record/#the-renewal-of-a-cloud-root): the session, the keys and the digests of their policies.

## Failure

- **A key made and not recorded.** The birth journal ([record 0005](../decisions/0005-a-ceremony-and-where-it-runs.md)) lists every ARN as it is created. `close` prints each key and its replica, and asks the holder to schedule their deletion with the deletion principal, the replica first, with a waiting period of 30 days. It does not delete them.
- **A key whose name never came back.** The run can stop between the request and the answer. The journal then says that a key was asked for. `close` prints the account, the Region and the tags that the key has, so that the holder can look for it. It does not ask the service itself.
- **A replica that failed.** The root is not complete: the first `apply` stops before it signs anything, and `status` shows the attempt as critical until a person runs `close`.
- **A deleted or disabled key** shows as check 1 at the next ceremony or drill. For a root key, that is a loss. The root has one key, so no root list can take it off the hosts: [`revoke`](/reference/cli/#revoke-for-a-companys-root-key) refuses (`last-root`) and says what is left to do by hand.

## Follow-ups

- A run of the birth, the renewal, an intermediate and the checks against a test account of the real service ([issue #12](https://github.com/truvity/ritueel/issues/12)). The script for it is `tools/kmsrun` ([its page](../contributing/kms-run.md)). It was not run yet.

## Standards

| Standard | Used for |
|---|---|
| [Control access to multi-Region keys](https://docs.aws.amazon.com/kms/latest/developerguide/multi-region-keys-auth.html), read 2026-11-11 | Replicating a key needs `kms:ReplicateKey` in the key policy of the primary key, and `kms:CreateKey` in the replica Region; updating the primary Region needs `kms:UpdatePrimaryRegion` in both Regions. So a policy that denies them to everyone but the break-glass principal stops a copy to another Region. |
| AWS Prescriptive Guidance, *AWS Key Management Service best practices* (published 2025-03-24), read 2026-11-13 | Limit who can schedule a key for deletion; a waiting period of 7 to 30 days, 30 by default; alarms on deletion events. |
| [AWS KMS developer guide](https://docs.aws.amazon.com/kms/latest/developerguide/), read 2026-11-02 | Multi-Region keys, key policies, condition keys, `ReplicateKey` (the key policy is not shared between the keys of a set) and the lockout check. |
| [RFC 5480](https://datatracker.ietf.org/doc/html/rfc5480), [RFC 9580](https://datatracker.ietf.org/doc/html/rfc9580) | The P-384 public key in X.509 and in OpenPGP. |
