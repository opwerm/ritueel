---
title: The run on the real AWS KMS
description: How to start tools/kmsrun, what it makes in a test account of AWS, what it costs, and how to clean up a run that stopped.
sidebar:
  order: 10
---

The tests of ritueel use a made-up AWS KMS in memory. `tools/kmsrun` runs the built `ritueel` once against the real service, with test keys, and then ends every key that it made.

**It was never run against AWS.** Its own tests run it against the made-up service. Until a run is done and written up in `docs/research/`, the pages that say "never run against the real service" stay as they are.

Nothing starts it by itself: no recipe, no workflow and no test. The maintainer decides when it runs. It changes an AWS account, so read the dry run first.

## What you need

- **An AWS account for tests**, with five roles: admin, ceremony, reader, break-glass and deletion. The first two and the last two are the roles of [the key policy](../reference/kms-root.md#the-key-policy). The reader is in no key policy, and the run shows that it cannot sign.
- **A profile for each role** in your AWS configuration, with a live session. The script reads the profile by its name and never prints it.
- **The own policies of the roles.** A ceremony reads the tags and the grants of a key, and the key policy allows that. So no boundary and no denial of the account may keep `kms:ListResourceTags` and `kms:ListGrants` from the ceremony role. The script finds this out with its first key, before it makes a root. The admin role needs `kms:ListKeys`, `kms:ListResourceTags` and `kms:DescribeKey` in its own policy, because the script counts the keys with it, also after they were given back to the account.
- **A word to the owner of the account.** An account may send a mail for each changed key policy and each scheduled deletion. The dry run prints how many such calls there are. Tell the person who gets the mails before you start.

## The environment file

The account, the roles and the profiles stand in one file. Keep it outside the repository: the script refuses a file inside it. Every line is `NAME=value`, a comment or empty.

```ini
ACCOUNT=123456789012
REGION=eu-west-1
REPLICA_REGION=eu-central-1

ADMIN_ROLE=arn:aws:iam::123456789012:role/example-admin
ADMIN_PROFILE=example-admin
CEREMONY_ROLE=arn:aws:iam::123456789012:role/example-ceremony
CEREMONY_PROFILE=example-ceremony
READER_ROLE=arn:aws:iam::123456789012:role/example-reader
READER_PROFILE=example-reader
BREAK_GLASS_ROLE=arn:aws:iam::123456789012:role/example-break-glass
BREAK_GLASS_PROFILE=example-break-glass
DELETION_ROLE=arn:aws:iam::123456789012:role/example-deletion
DELETION_PROFILE=example-deletion

# the built program, and a folder for what the run writes, also outside the repository
RITUEEL=/home/you/kms-run/ritueel
WORK=/home/you/kms-run/work

# no run before this day
NOT_BEFORE=2030-01-31
```

Two more lines are optional. `WAIT_DAYS` is the waiting period of a deletion, 7 to 30, and 30 without the line. `AWS_CONFIG_FILE` is the path of another AWS configuration file.

## Start it

Build both programs from the same commit, inside the devbox shell:

```sh
just go-build
cp bin/ritueel /home/you/kms-run/ritueel
go build -o /home/you/kms-run/kmsrun ./tools/kmsrun
```

Then read the dry run. It makes no call, starts no program and writes nothing:

```sh
kmsrun -env FILE plan
```

It prints each step with the calls that change something or sign, how many of them have to be refused, the number of keys, the cost and the days until the keys are gone. Then start the run:

```sh
kmsrun -env FILE -yes run
```

What the script prints has `<account>`, `<admin role>` and `<admin profile>` in place of the real names. **The files in `WORK` have the real names.** Do not commit them or paste from them.

## What it does

| Step | What happens | Keys |
|---|---|---|
| 1. probe | The break-glass role makes the replica. The nine checks run. Twelve calls have to be refused. | 1 and a replica |
| 2. birth | `new --test-root`, then `apply` makes a test root. | 2 and their replicas |
| 3. signing key | One single key is made for the steps 4 and 6. | 1 |
| 4. request with a proof | `check request`, then `apply` signs an intermediate. Two answer files stand. | none |
| 5. plain request | `apply` stops before its first signature while a folder takes no file. Then it signs, and one answer file stands. | none |
| 6. release | `sign release` signs a file. | none |
| 7. renewal | The yearly renewal, on a copy of the bundle. | none |
| 8. clean-up | Every key is given back to the account and its deletion is scheduled. | none |

That is 4 keys and 3 replicas. **The limit is 6 keys**, each counted once with its replica. Before a step that makes a key, the script counts the test keys of the account in both Regions, the keys that it noted, and the keys whose name did not come back. A key that waits for its deletion counts too. When the keys that are still to be made would go above the limit, it stops and asks for none. So a second whole run has to wait until the keys of the first one are gone.

Every key is `ECC_NIST_P384` with the usage `SIGN_VERIFY`, and has the tag `ritueel-test=true` from the call that makes it. The clean-up ends no key without this tag.

## What it costs

AWS asks USD 1 a month for each key and for each replica, counted by the hour. Seven of them cost about one US cent an hour. A key that waits for its deletion costs nothing. The signatures cost a small part of a cent. The prices are those of the [AWS KMS price page](https://aws.amazon.com/kms/pricing/), read on 2026-12-30.

A key with a replica is gone after twice the waiting period at the earliest, because AWS starts its wait when the replica is gone.

## When a run stops

A step that fails stops the run, and nothing is cleaned. The keys stay, and they cost money until the clean-up. You can do two things:

- **Go on.** Give `kmsrun -env FILE -yes run` again. The steps that are done are not done again. The step that stopped starts again on a new copy of the bundle. When a session ended, take a new one first.
- **Clean up.** Give `kmsrun -env FILE -yes clean`. After that this run cannot go on: a new run needs a new folder `WORK`.

**Do not delete `WORK` before every key waits for its deletion.** The file `state.json` and the birth journals in it say which keys were made.

The clean-up works in this order for each key:

1. It gives the replica and then the key back to the account, with the policy that names the account root.
2. It reads both policies back.
3. It schedules the deletion of the replica and of the key.
4. It reads the state of both.

Then it prints every test key of the account with its state. The exit code is 0 only when each of them waits for its deletion. When one key fails, the others are still ended. You can give `clean` again as often as you need. `kmsrun -env FILE list` prints the list alone and changes nothing.

A test key that this run did not make is shown and left. `kmsrun -env FILE -yes -every clean` ends every key of the account with the tag `ritueel-test=true`, also those of another person.

## What it cannot show

- **A refusal shows the key policy only when AWS says so.** When the own policy of a role forbids a call too, the call is refused whatever the key policy says. The script prints which policy refused, in fixed words, as far as the answer of AWS tells it.
- **The renewal does not use the program file.** It is due ten months after the birth. So the script runs the code of ritueel inside its own process, with a clock that stands ten months ahead. The calls to AWS keep the real time.
- **A disabled key is not tried.** The run shows that a key that waits for its deletion does not sign.
- **The change of the primary Region is not tried.**

## After the run

Write the result as [research](research.md#the-shape-of-a-result), with the version, the day and what AWS answered, and without a name of the account. Then change the pages that say the store was never run against the real service.
