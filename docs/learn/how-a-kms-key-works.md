# How does a KMS key work?

*This page is read here, in the repository. It is not a page of the site [ritueel.id](https://ritueel.id/).*

AWS KMS (Key Management Service) keeps keys that can sign but cannot be taken out. A program asks it to sign a digest, and it answers with the signature. A cloud root has no card, no PIN and no touch, so the rules about who may ask are the whole protection. A deleted key is gone for good, after a waiting period of 7 to 30 days, and can no longer sign.

So this page spends most of its words on the rules about who may ask.

ritueel is early: its versions are unsigned pre-releases. The cloud root is built for a company's root, and was never run against the real AWS KMS. What is missing is under [Not built yet](#not-built-yet). Prices and limits change. Check these facts again before you rely on one: see [Sources](#sources).

This page assumes the [basics](what-is-a-root.mdx#keys-from-zero) and [the custody chain](custody-chain.md). A cloud root is link 1 of that chain, the way a root card is. The rare, manual use of it is [a ceremony](../glossary.md). The steps to set one up are [Prepare the cloud root](../guides/prepare-the-cloud-root.md). A deleted key or a locked account is a case for [Recover](recover.md). This page is the cloud counterpart of [how a YubiKey holds keys](how-a-yubikey-holds-keys.md). It also explains the "read from the service" kind of evidence in [what a key store can prove](what-a-store-can-prove.md).

## What it is made of

A KMS key is a record in an AWS account. The account is its boundary: the roles, the policy and the trail all belong to it. The key material is inside AWS's hardware security modules (HSMs). Seven parts take part in a signature.

- **The roles.** The people and programs that call KMS do so through roles. The key policy names them.
- **The key policy.** One per key, and the first gate. It decides who may sign, read and manage.
- **The key.** A KMS key is a container for key material, named by an ARN: `arn:aws:kms:REGION:ACCOUNT:key/KEYID`. The ID is generated and has nothing to do with the material. A multi-Region key's ID starts with `mrk-`. Four things are fixed when the key is made, and none can be changed after:
  - the key spec, which is the kind of key (for example `ECC_NIST_P384`);
  - the use (sign and verify; each key has exactly one use);
  - where the material was born, the origin (`AWS_KMS` means inside KMS);
  - whether it is multi-Region.
- **The alias.** A name that points at a key. It is a separate thing: it can be moved to another key of the same key spec and use. It is deleted with the key. A policy that names the alias matches only a request that names the alias too. So a policy or a record should name the key by its ARN.
- **A replica.** A copy of a multi-Region key in a second Region. See the table below.
- **The trail.** CloudTrail records every call to KMS, including every `Sign`. It belongs to the account, not to the key.
- **The alarm.** An alarm can watch the trail for a `Sign` and send a message.

Grants, tags and a description are separate things attached to the key. A grant can allow but never deny. Tags and aliases can be read by policies, so the right to change them is itself a power over the key.

**What a replica shares and what it does not**

| Same on the primary and the replica | Separate on each |
|---|---|
| The key ID (only the Region in the ARN differs) | The key policy |
| The key material, so the same public key | The grants |
| The origin, the key spec and the use | Whether it is enabled |
| Which one is primary | The aliases, the tags and the description |

AWS does not copy any of the right-hand column. A replica made without a policy gets the default policy. A replica is a full key: it can sign when the primary and the other replicas are disabled. It needs the primary only for rotation and for moving the primary to another Region. Only a primary can be replicated, and there is one key per Region in a set. A single-Region key can never be turned into a multi-Region key.

## What limits it

- **Key spec, use, origin and multi-Region cannot change.** To change one you make a new key. A new key has a new public key.
- **It cannot be exported.** AWS says in its KMS FAQ that the private key is made inside KMS and never leaves it unencrypted. AWS also says there that its HSMs are validated to FIPS 140-3 Security Level 3. Those are AWS's claims.
- **It cannot prove where it was born.** `GetPublicKey` returns the key's ARN, the public key, its spec, usage and algorithms. It returns no certificate and no signed statement about where the key was born. The FIPS validation is a claim about the service, not about this key. A card can give a certificate that names its serial number; for a KMS key you read the key's description and policy from AWS instead.
- **No PIN or touch on `Sign` itself, and no limit per session.** `Sign` has no field for either. The only proof of who is calling is the role session, and a session can sign many times. In the design, ritueel does not ask how the session was made. The decision record that says so is in [Sources](#sources).
- **It cannot rotate by itself.** Automatic rotation exists only for symmetric keys. For a signing key, rotating means a new key with a new ID, a new public key and a new fingerprint.
- **Nothing inside KMS protects it from whoever can write its policy.** Anyone who can change the key policy, create grants, or change the tags and aliases that policies read can give themselves the right to sign. So the protection rests on a narrow policy and on the controls around it, listed below.
- **The policy can lock you out.** By default no one may use a key unless a key policy, an IAM policy or a grant allows it. This holds even for the account root user and the key's creator. AWS refuses a new policy that would stop its caller from changing the policy again. That check can be switched off; AWS says not to do so lightly.
- **Speed and size.** The message is up to 4096 bytes. For more, send a digest and say so. The default quota for ECC keys is 1,000 cryptographic requests a second per account and Region, shared with `Verify`. It can be raised. An example further down the AWS page on request quotas gives a smaller figure. AWS publishes no signing time, so none is given here.

**Disabling and deleting**

| State | Sign | GetPublicKey | Can it come back? |
|---|---|---|---|
| Enabled | works | works | not applicable |
| Disabled | fails | works | yes, enable it again |
| Pending deletion (7 to 30 days; 30 by default; up to 24 hours longer) | fails | fails | yes: cancel before the period ends. The key then comes back Disabled and must be enabled. |
| Deleted | gone | gone | no. The key, its material, its metadata and its aliases are deleted for good. |

- AWS advises disabling instead of deleting when you are not sure. A key that was made only in KMS has no other copy. A replica in another Region may be the only surviving copy.
- A primary that has replicas waits in a state called pending replica deletion until every replica is deleted. Only then does its own waiting period start. A replica can be deleted at any time and made again from the primary. To remove a primary and keep a replica, first promote the replica.
- A deleted key can no longer sign. Its public key may live on outside KMS, and an alarm cannot see its use there.

## How a signature happens

1. **Someone signs in and takes the role.** This is where a person takes part: the sign-in, once, not each signature.
2. **The role session calls `Sign`** with the key's ARN, a digest and an algorithm.
3. **The key policy decides:** is this role allowed, and this algorithm? A policy can also require a digest rather than a message.
4. **KMS signs inside the HSM.** There is no PIN and no touch.
5. **KMS returns the signature,** with the key ARN and the algorithm.
6. **The call is written to the trail.** An alarm can fire on it (optional).

- The digest is made by the caller. KMS signs what it is given and cannot show what it is signing, as with a card.
- The signature is a DER object for an ECDSA key. It carries no time. Record the key and the algorithm, because verifying needs them. Anyone with the public key can verify outside KMS.
- The trail records who called (the role and the session), when, from which address, and which key. It leaves out the answer. A trail can be set to leave out KMS events altogether, so be careful who may change a trail.

## How you could use it

The first part is built, and was tried with a made-up service only. The second is not built yet, except a library that no command uses: see [Not built yet](#not-built-yet).

**A root with a replica.**

- One multi-Region key: a primary in one Region and a replica in a second.
- In the design, a KMS root has these parts, and ritueel never schedules a deletion:
  - key spec P-384;
  - use sign;
  - born in KMS (ritueel refuses a key with imported material);
  - no alias on a key that ritueel creates (the key is named by its ARN); an adopted key may carry one;
  - a separate policy on the replica.
- See [the cloud root](../reference/kms-root.md) and [prepare the cloud root](../guides/prepare-the-cloud-root.md).

**A delegated key with exactly one signer.**

- A key that a requester holds in its own KMS account and that the root certifies.
- In the design, ritueel reads the key, its policy and its public key from AWS KMS. It refuses the key unless every statement in the key policy that allows `Sign` names the same single principal: a role or a user.
- In the design, that check reads the statements of the key policy of one key only. It does not see IAM policies, grants, role chains or the policies of the replicas of a multi-Region key. It does not count a principal that may write the policy or make grants. This is why the design denies grants (below).
- In the design, a key in another account is read through a small read-only role in that account.

## What a policy should say

Each rule is followed by its reason and by whose rule it is. ritueel follows a rule marked as its design when it makes a company's root, and this was never tried with the real service.

- **Name the key by its ARN, not by an alias.** An alias is a pointer that anyone with the right permission can move. *ritueel's design.*
- **Let as few roles sign as the job needs.** Whoever can sign can sign. In the design, a root lets the ceremony role sign. In the design, a delegated key lets exactly one principal sign, a role or a user (hand-off contract). Never the admin role or the account root.
- **Say what it may sign:** one algorithm (`ECDSA_SHA_384`) and digests only. This limits what a stolen session can do. *ritueel's design.*
- **Say how the signer got in.** AWS does not set `aws:MultiFactorAuthPresent` for a federated sign-in. So a hardware-key sign-in can be shown to AWS only as a session tag that the provider sets. That proof is only as good as the provider. In the design, ritueel asks for no particular sign-in. Making the role hard to assume is the holder's job.
- **Deny grants to everyone.** A grant can hand out `Sign` to anyone and cannot be denied by another grant. *ritueel's design.*
- **Keep `PutKeyPolicy` with one admin role.** A new policy can say who signs, and AWS refuses a policy that would lock out its caller. So the admin role keeps the act and has no right to sign. *ritueel's design.*
- **Alarm on every `Sign`, and keep the trail safe.** The call is the only trace, and a trail can leave KMS events out. These controls are the holder's.

A key policy can also limit where a replica may go, with the condition keys `kms:ReplicaRegion` and `kms:PrimaryRegion`.

## A YubiKey slot and a KMS key, side by side

| | A PIV slot | A KMS key |
|---|---|---|
| Where the key is | In the card's chip, in one slot. | In AWS's HSMs, in one Region, and in a second with a replica. |
| What guards a signature | The slot's PIN and touch rules. | The key policy and the caller's role session. |
| What proves where it was born | The card's certificate, signed under Yubico. | No certificate; AWS states FIPS validation of its HSMs. |
| What a copy means | A key born on the card has no copy. | A replica is a copy by design. |
| What a loss means | The key is gone with the card. | A deleted key is gone after 7 to 30 days. |
| What a thief needs | The card, the PIN, and a touch if the rule asks. | Permission. No physical thing. |
| What it costs | A card, bought twice. | See below. |

- **Where it is.** A PIV key never leaves the card. A KMS key never leaves unencrypted, and one session can sign many times.
- **What proves where it was born.** The card's certificate says: made on this card, with this serial, firmware and rules, and anyone can ask for it without the PIN. For a KMS key you read the description and policy from AWS, and AWS's statements are claims.
- **A copy.** One imported into a PIV slot is a copy, and attestation will not vouch for it.
- **A loss.** A card reset deletes every key, so the answer is a second, independent card. A lost AWS account makes the key unreachable, and a replica may be the only other copy.
- **A thief.** For KMS: a session of a role the policy allows, or the right to rewrite the policy, make grants or edit tags and aliases.
- **Cost of a KMS key.** USD 1 a key a month, prorated hourly; a replica is billed as a key. AWS's own example, an ECC P-256 key signing 100,000 files, is USD 0.15 per 10,000 requests. AWS shows no separate figure for P-384. Asymmetric requests are outside the free tier.

Next: [a key in a file](a-key-in-a-file.md).

## Not built yet

- A run against the real AWS KMS of a company's root. ritueel makes the root there, with its key policy and the checks that read it, renews it each year and signs an intermediate with it. All of this was tried with a made-up service only ([the cloud root](../reference/kms-root.md)).
- The adoption of a key that already exists.
- A run of `check request` against the real service. The command reads a delegated key from AWS KMS and lists every principal that its default policy allows to sign ([commands](../reference/cli.md)); it was tested with made-up answers only.

## Sources

- The reads of AWS's documentation on this page were made on 2026-11-10 and not repeated since. No call was made to AWS. Prices and limits change: check again before you rely on one.
- [Record 0004](../decisions/0004-the-cloud-root.md): the decision that ritueel does not ask how the session was made and asks for no particular sign-in. Making the role hard to assume is the holder's job.
- The fact that `aws:MultiFactorAuthPresent` is not set for a federated sign-in: IAM global condition keys, read 2026-11-10.
- The condition keys `kms:ReplicaRegion` and `kms:PrimaryRegion`, which limit where a replica may go: AWS KMS condition keys, read 2026-11-10.
- The price of USD 1 a key a month, prorated hourly, and a replica billed as a key: AWS KMS pricing, read 2026-11-10.
- The default quota of 1,000 cryptographic requests a second for ECC keys, shared with `Verify`: AWS KMS request quotas, read 2026-11-10. An example further down the same page gives a smaller figure.

All read 2026-11-10. AWS KMS developer guide, `https://docs.aws.amazon.com/kms/latest/developerguide/`:

- [concepts](https://docs.aws.amazon.com/kms/latest/developerguide/concepts.html);
- [key policies](https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html) and [the default key policy](https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-default.html);
- [condition keys](https://docs.aws.amazon.com/kms/latest/developerguide/conditions-kms.html) (`kms:ReplicaRegion`, `kms:PrimaryRegion`);
- [grants](https://docs.aws.amazon.com/kms/latest/developerguide/grants.html);
- [aliases](https://docs.aws.amazon.com/kms/latest/developerguide/kms-alias.html);
- [multi-Region keys](https://docs.aws.amazon.com/kms/latest/developerguide/multi-region-keys-overview.html);
- [key states](https://docs.aws.amazon.com/kms/latest/developerguide/key-state.html) and [deleting keys](https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html);
- [rotation](https://docs.aws.amazon.com/kms/latest/developerguide/rotate-keys.html);
- [request quotas](https://docs.aws.amazon.com/kms/latest/developerguide/requests-per-second.html);
- [CloudTrail, the Sign event](https://docs.aws.amazon.com/kms/latest/developerguide/ct-sign.html).

AWS KMS API reference, `https://docs.aws.amazon.com/kms/latest/APIReference/`: [Sign](https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html), [GetPublicKey](https://docs.aws.amazon.com/kms/latest/APIReference/API_GetPublicKey.html), [PutKeyPolicy](https://docs.aws.amazon.com/kms/latest/APIReference/API_PutKeyPolicy.html), [CancelKeyDeletion](https://docs.aws.amazon.com/kms/latest/APIReference/API_CancelKeyDeletion.html) (the key comes back Disabled), [CreateKey](https://docs.aws.amazon.com/kms/latest/APIReference/API_CreateKey.html) and [ReplicateKey](https://docs.aws.amazon.com/kms/latest/APIReference/API_ReplicateKey.html) (only a primary can be replicated; a single-Region key cannot become multi-Region).

Other AWS pages: [AWS KMS pricing](https://aws.amazon.com/kms/pricing/) (USD 1 a month, prorated hourly; the P-256 example); [AWS KMS FAQ](https://aws.amazon.com/kms/faqs/) (FIPS 140-3 Security Level 3; the key never leaves unencrypted); [IAM global condition keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html) (no multi-factor flag for a federated sign-in).

Checked against the repository: 2026-12-17.
