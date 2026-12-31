---
title: The role that signs releases
description: What the role of a release workflow needs in AWS KMS for ritueel sign release, how its signing key looks, and what ritueel checks and does not check.
sidebar:
  order: 20
---

*The command `ritueel sign release` is built. It was tested only against a made-up service in the tests of the project. It was never run against the real AWS service, and no release was signed with it. Commands and flags may still change.*

[`ritueel sign release`](/reference/cli/#sign-a-release) runs in a workflow with no person there. It signs with a signing key that lives in AWS KMS. This page says what that key and the role of the workflow must be. For [a key for software](/reference/bundle/#a-signing-key-in-aws-kms), `ritueel apply` makes the key and writes its key policy. ritueel makes no role.

## The key

| Property | Value |
|---|---|
| Spec and use | `ECC_NIST_P384`, `SIGN_VERIFY` |
| Origin | `AWS_KMS`: the key was born in the service and cannot leave it |
| Regions | One. A key of many Regions is refused, because the keys of a cloud root are made that way |
| State | `Enabled` |
| In the public key file | A signing subkey of your main key, with its back-signature |

A signing key is never a root key or a main key ([record 0009](../decisions/0009-release-keys-and-the-keyring.md)). Use the key for releases and for nothing else.

## The role

The role needs three permissions, and only on this one key:

| Permission | Why |
|---|---|
| `kms:DescribeKey` | To see that the key is a single, enabled key of the right kind |
| `kms:GetPublicKey` | To compare it with the public key file |
| `kms:Sign` | To sign one digest |

Let the key policy name this role as the only one with `kms:Sign`. Bind that permission to these two conditions, so that the key signs nothing else. [The policy that `ritueel apply` writes](/reference/bundle/#the-key-policy-of-a-signing-key) does all of this:

| Condition | Value |
|---|---|
| `kms:SigningAlgorithm` | `ECDSA_SHA_384` |
| `kms:MessageType` | `DIGEST` |

Let only the one release workflow take the role, with the short-lived identity that the workflow gets from its host. No person takes it, and no long-lived access key is stored for it. Give the role no other permission in the account. Never delete the role and make it again while its key stands: [the key policy does not know the new one](/reference/bundle/#never-delete-and-make-again-one-of-the-three-roles).

ritueel takes the credentials that the AWS tools find in the workflow. It never prints them and never writes them to a file. When it finds none, it stops with exit code 1.

## What you must check yourself

The role has no permission to read the policy of its key. So `sign release` does not see any of this:

- who else may sign with the key, by its policy or by a grant;
- who may take the role;
- who may change the policy or schedule the deletion of the key.

Look at these with the role that manages the key. `ritueel apply` reads the key policy, the tags and the grants when it makes the key, and never again. Set an alarm on each use of `kms:Sign` that no release explains. While `apply` makes the key, the admin role can sign with it too. So look once before the first release: the audit trail must show [exactly one `Sign` with the key, by any role or user](/reference/bundle/#a-signing-key-in-aws-kms), and that one is of the ceremony. The audit trail can be some minutes late. When it shows another one, or none, do not use the key and revoke it.

## What is sent and what comes back

The file never leaves the workflow. ritueel makes the SHA-384 digest itself and sends only that. It verifies the answer with the public key from your file, and writes the signature only when it is good.

## When it refuses

These are codes of the service and its key. The codes of the public key file and of the files are with [the command](/reference/cli/#sign-a-release).

| Code | Exit | Meaning |
|---|---|---|
| `kms-multi-region` | 3 | The key is a key of many Regions. |
| `kms-key-spec` | 3 | The key has another spec, use or origin, or it is not managed by you. |
| `kms-account` | 3 | The service described another key than the one you named. |
| `kms-key-mismatch` | 3 | The public key in the service is not the one in the public key file. |
| `kms-signature` | 3 | The answer is not a signature of the signing key. |
| `kms-state` | 4 | The key is not enabled. |
| `kms-access-denied` | 4 | The role may not make the call. |
| `kms-address` | 4 | A setting sends the calls to another address than the one of AWS. Nothing was asked there. |

Any other fault of the service, and no answer, is exit code 1. In every one of these cases no signature file is written.
