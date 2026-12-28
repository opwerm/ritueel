# Governance

This file says who decides what in ritueel, how a decision is made and kept, and how releases are numbered.
It describes the project as it is today: one maintainer, early versions (the newest, 0.2.0, is an unsigned pre-release), and a plan to tighten the rules before production use.

## Branches and versions

- `main` is the only long-lived branch. Every change reaches it through a pull request.
- Versions follow semantic versioning. Until the first stable release they are pre-releases named `v0.x.y`; a `v0` minor release may change commands, output and flags, and says so in the CHANGELOG. The files that a release writes are the exception ([below](#formats-fixed-by-the-first-version)).
- **A published version is never reused, moved or deleted.** Module proxies cache every version they have seen, so reuse breaks checksums. A tag ruleset enforces it for `v*` tags. A mistake is fixed by the next version.
- Published history is not rewritten. One exception: before the first version ships, while the design and the decision records are being completed, the maintainer may rewrite or remove history, decision records and documentation to take out content that leaked, or to simplify the repository and reduce the context a reader needs. Released versions and their tags are never rewritten.
- Compatibility follows semantic versioning once there is a stable release. A breaking change ships in a major release, or in a minor release that says so in the CHANGELOG, announces it and carries an upgrade note. What a released version wrote stays readable by every later version. The hand-off contract with other systems is versioned and checked for breaking changes.

### Formats fixed by the first version

The first version is 0.1.0, an unsigned pre-release. The formats that it really writes are fixed from then on. What a released version wrote stays readable by every later version. Commands, output, flags and exit codes may still change.

Version 0.2.0 adds the renewal of a key on a root card: the change `renew` and the member `renewal` in `plan.json` and `record.json`. They are fixed from 0.2.0 on.

A change to a member or a rule of a fixed file is a new version of that file. There is one exception. A wanted file, `ritueel.yaml` included, may get a new optional member without a new version: an older program refuses such a file and names the member, which is safe.

| Fixed file | The page that owns its format |
|---|---|
| `history/<ceremony>/plan.json`, `attempt.json` and `record.json`, closing records included | [Ceremony records](docs/reference/ceremony-record.md) |
| `history/<ceremony>/births.jsonl` and `signatures.jsonl`. They have no version member: the plan and the attempt of the same folder carry it | [Ceremony records](docs/reference/ceremony-record.md) |
| `ritueel.yaml`, `want/roots/`, `want/delegations/`, `want/openpgp.yaml` and their copies in `wanted/` | [The bundle](docs/reference/bundle.md) |
| `want/cards/` | [Cards](docs/reference/cards.md) |
| `roots/<label>/root.json` | [The bundle](docs/reference/bundle.md) |
| `roots/<label>/attestation/`, `recovery.pub.pem`, `recovery-pair.json` and `recovery-software-pair.json` | [Cards](docs/reference/cards.md) |
| `root-list.json`, `root-list.jws` and `ca-bundle.pem` of a trust set, and a removal authorisation | [The root list](docs/reference/root-list.md) |
| `keyring.gpg` in its first form | [The keyring](docs/reference/keyring-package.md) |
| The certificates and vouching files of a person's trust set | [Personal OpenPGP](docs/reference/personal-openpgp.md) |
| The requests, proofs and answers of the types `x509-intermediate` and `openpgp-subkey` | [Hand-off contract](docs/reference/hand-off-contract.md) |
| The request and the answer for the secrets of a card | [Ceremony records](docs/reference/ceremony-record.md) |
| `sealed/cards/` | [Cards](docs/reference/cards.md) |
| `sealed/encryption/`, and the key files of the key directory | [The bundle](docs/reference/bundle.md) |
| `drills/<time>-restore.json` | [The restore check](docs/reference/drill.md) |
| Revocation files | [Revocation material](docs/reference/revocation-material.md) |
| The recovery paper and the file of the pair in software | [Recovery paper](docs/reference/recovery-paper.md), [the software pair](docs/reference/recovery-software.md) |

`transcript.txt` is text for people and is not a format. Parts that are not built stay open and can change: the type `ssh-ca-key`, the SSH CA key list, CRLs, the cloud root (`aws_kms`), the blocks `keyring` and `keyservers`, the renewal of anything but a key on a root card, the offline system and its stick (with the trace area), and the card maps.

## Roles

**Maintainer.** The maintainer is the sole maintainer today. The maintainer decides scope, accepts ADRs, grants compatibility exceptions and cuts releases. The maintainer merges, or lets an agent working for the maintainer merge (Review rules).

**Reviewers.** Anyone may review a pull request. A review from a non-maintainer is welcome and is read, but it does not replace the maintainer's decision. Reviewers who work in a part of the code for a long time may be named as code owners when the rules tighten (see below).

**Review agent.** An AI agent that reviews pull requests adversarially. It reads the diff, looks for faults and missing tests, and reports findings on the pull request. It is read-only: it does not edit the branch, approve alone, merge or decide scope. It is a different agent from the one that wrote the change.

**Contributors.** Anyone who sends an issue or a pull request. See [CONTRIBUTING.md](CONTRIBUTING.md). A contributor may be a person or an AI agent working for a person. The person is responsible for the work.

## Scope

ritueel owns root keys and root transitions: X.509 CA roots and OpenPGP primary keys, across key stores. It creates them, vouches for the next one, overlaps, supersedes, revokes and expires them, and it runs the ceremonies for intermediates, produces the trust files, and keeps ceremony records. It does not sign online, issue leaf certificates or store secrets. The scope is recorded in [record 0001](docs/decisions/0001-what-ritueel-is.md).
New scope enters only through an ADR that names its owner, its boundary and its non-goals.
A change to the design model (the shape of the parts and how they depend on each other) also needs an ADR.

## How a decision is made

1. **Proposal.** Open an issue with the *Decision proposal* form. State the question, the context, the options with pros and cons, and the options you would not take. Label `status:needs-decision` is added.
2. **Discussion.** Comments on the issue. The maintainer may also discuss it internally. Internal discussion can hold material that must not be public, such as details of a private deployment.
3. **ADR pull request.** When the direction is clear, someone opens a pull request that adds `docs/decisions/NNNN-title.md` with status `Proposed`. It follows the [template](docs/decisions/0000-template.md) and must list the roads not taken. The order of work is in [Decision records](docs/contributing/decisions.md); the format and the status values are in the [decisions README](docs/decisions/README.md).
4. **Accepted.** The numbered sentences of an `Accepted` record are decided. The maintainer's acceptance is the decision: the maintainer accepts the record on the pull request or to the agent, and it is then merged with status `Accepted`, by the maintainer or under the delegation of the Review rules. An agent never accepts a record on its own. What is not yet proven or only proposed sits in the section "Not yet proven or only proposed", one line each with its issue, and does not keep the record `Proposed`. A rejected proposal is merged with status `Rejected`, so the reasoning is kept.
5. **Changing a decision.** Until the first release, during the design phase, the maintainer may have a record rewritten in place, merged with another, renumbered or removed; the earlier text stays in git history, and the site keeps no redirect for an old address. From the first release on, records are append-only: a new ADR supersedes the old one, and the old status line says so (`Superseded by NNNN`, or `Accepted; amended by NNNN`). The rules are in the [decisions README](docs/decisions/README.md).

Small changes that follow existing ADRs need no proposal. A pull request is enough.

### From internal reasoning to a public ADR

Draft ADRs, research and stakeholder input are written in internal discussion first. They may name deployments, accounts, teams and people.
Only the final ADR is public. When the maintainer decides:

- the final ADR is written fresh for the public repository, not copied;
- it keeps the question, the options, the decision, the consequences and the roads not taken;
- it names no private deployment, account, hostname, ticket or person other than the maintainer, and uses neutral examples (`example.com`, `acme`);
- the internal draft is marked as decided and links to the public ADR.

Roadmap, features, architecture and decisions are public. Internal reasoning and per-deployment rollout notes are not.

## Review rules

**Now.** Every change to `main` goes through a pull request. The maintainer reviews it, and the review agent reviews it too. Findings from the review agent are answered or fixed, and the pull request is merged when checks pass. Changes that touch key handling, signing, revocation, trust files or the hand-off contract also carry a short security note in the pull request: what could go wrong, and which test shows it does not.

**Agents.** The maintainer merges, or may let an agent working for the maintainer merge. That is the maintainer's standing word, and the maintainer can take it back at any time. An agent opens the pull request, keeps CI green and answers or fixes the review bots' threads. Without the word it reports the pull request URL, the head sha and the CI result, never merges and never uses `--admin`. With it, it merges only when every required check passed on the head commit and the findings are answered, as a rebase pinned to that head, one pull request at a time, and then checks `main` and reports; the conditions are in [record 0013](docs/decisions/0013-an-agent-may-merge-for-the-maintainer.md). The merge uses the maintainer's administrator right (`--admin`) because the repository requires a review that the maintainer cannot give to a pull request under the maintainer's own account, and uses it for nothing else, never to pass a check that did not pass. Under the delegation no person reads a change before it lands; the maintainer reads after. That is acceptable only at today's stage, one maintainer and an early, unsigned version. An agent never decides scope, never accepts or rejects a decision record, never tags or releases, and never changes governance files without the maintainer, who merges `GOVERNANCE.md` personally.

**Later.** The rules tighten before ritueel is used for production roots. The bar is:

- a `CODEOWNERS` file;
- two approvals on a pull request;
- a named security owner for security-sensitive paths;
- an independent security review of the ceremony and key handling code.

When a rule on this list takes effect, an ADR records the date and this file is updated in the same pull request. The delegation of **Agents** ends when the first of these rules takes effect: from then on a person other than the author reads a change before it lands.

## Standards

Every standard ritueel claims is listed with the version it follows. A deliberate deviation from a standard needs an ADR.

## Public repository hygiene

This repository is public. Code, docs, the CHANGELOG, tests, commit messages and pull requests name no real organisation account, hostname, cluster, ticket or secret path, and no person other than the maintainer. Use neutral examples. No key material is committed.

## Changing these rules

Open a pull request that changes this file. The maintainer decides. A change that makes the rules looser needs an ADR.
