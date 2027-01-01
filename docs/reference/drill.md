---
title: Drills and the restore check
description: What a drill is, the restore check of a copy of a key directory, its steps and report, the planned scripts, and when a drill is due.
sidebar:
  order: 13
---

*Built so far: the restore check of a copy of the key directory of a person's own OpenPGP key, and its report file. Not built: the same check for a company's roots and the walk-through scripts. This is the page that [record 0007](../decisions/0007-changing-and-losing-a-root.md) leaves for the command, the report and the scripts; the rest of the code is [issue #68](https://github.com/truvity/ritueel/issues/68) for the restore check and [issue #20](https://github.com/truvity/ritueel/issues/20) for the scripts: the adoption drill ([issue #48](https://github.com/truvity/ritueel/issues/48)), which is the lost-card drill, is part of M4, and the others come in M7. The ideas are taught in [The history](/learn/the-history/) and the guides [Back up and restore](/guides/back-up-and-restore/) and [Run a drill](/guides/run-a-drill/).*

A restore you have never practised is a hope. A drill is a practice run with a known start and a known end, on test keys, so that the first real run is not the first run. There are two kinds: a **check** that reads the real state and signs nothing, and a **walk-through** that runs ceremonies on test roots.

## The restore check

The restore check answers one question: is this copy of the key directory the kept key of this bundle, whole and usable? A person copies the key directory to a second place, and the check proves that the copy opens ([record 0008](../decisions/0008-a-persons-own-key.md), rule 6; [record 0007](../decisions/0007-changing-and-losing-a-root.md), rules 24 to 26).

```sh
ritueel check restore --key-dir COPY [--passphrase-fd N] [--expect-last DIGEST] [--accept-not-run N]... --dir BUNDLE
```

- `--key-dir COPY` is the copy to check. It is needed. It is read and never written, so it may be on a medium that cannot be written. The copy must be outside the bundle, and the bundle outside the copy, because the report is written into the bundle. A bundle folder that is the copy or lies inside it is refused first, before anything is read or asked. A copy that is in the bundle folder, a copy inside the work tree of the repository that holds the bundle, and a copy that cannot be read or compared are refused when the copy is opened for step 5, after the bundle was read and before the passphrase is asked. All of these are exit 4, reason `key-dir`.
- `--passphrase-fd N` gives the passphrase of the key files to a script: one line, read once. `0` is standard input. Without it the passphrase is typed once at a terminal; with no terminal and no `--passphrase-fd` the command is a usage error.
- `--expect-last DIGEST` is the digest of the newest ceremony record that you kept apart from the bundle: 64 lower-case hexadecimal digits. Step 2 holds the bundle to it. It is the end of the history, so it changes with every ceremony: write down the newest one.
- `--accept-not-run N` accepts that step `N` (1 to 7) did not run, so that it does not stop the copy from passing. Give it once for each step.
- `--dir BUNDLE` is the bundle folder, as for every command. The bundle must be a personal bundle with a completed adoption of a key. A company's bundle is refused with the reason `not-personal`, a personal bundle with no adoption with `no-adoption`, and a bundle that holds a record this version does not judge (another kind or more than one adoption) with `record-not-judged`, and a history of more than 64 completed ceremonies with `history-too-long`, all with exit 3: the check of cards, of a cloud key and of a root list is not built.

The check never writes into the copy and signs nothing. The one file that it writes is its report, into the bundle ([the report](/reference/drill/#the-report)). It asks for **one passphrase, once**, and never asks again: a wrong one, or one that the passphrase rules refuse, ends the run (exit 4, reason `wrong-passphrase`). It prints no key, no certificate and no revocation signature. What it prints about the key and the bundle is the fingerprint of the adopted key and the digest of the newest ceremony record, both only from files of the bundle that were checked, and, when step 4 fails, the end date of the key or the words that it is revoked. For a key that you ended with `ritueel revoke` it also prints that the key is ended, and the reason.

| # | Step | Passes when | Does not run when |
|---|---|---|---|
| 1 | The ceremony records | `check history` finds no failing finding: the hash chain is whole. | never |
| 2 | The last digest | The digest of the newest ceremony record equals `--expect-last`, the note the holder kept apart ([The history](/learn/the-history/)). It fails when the history holds no record. | `--expect-last` is not given; step 1 failed |
| 3 | The signed commits | Not built. | always: "the check of signed commits is not built yet" |
| 4 | The key and what expires | No ceremony attempt is open, the key is not revoked, the certificate states an end, and the end is not within 30 days. For a key that you ended, only the open attempt counts ([below](#a-key-that-you-ended)). | the certificate could not be read (step 7 failed) and no attempt is open; step 1 failed |
| 5 | The key file | The key file of the copy opens under the passphrase and is the adopted key: the fingerprint and the creation time that the bundle records, and a secret that fits the public part of the certificate. | step 1 or step 7 failed |
| 6 | The revocation files | Each revocation file that the bundle lists is in the copy, opens under the same passphrase, is one revocation of the key, carries the reason that its name says, has the digest that the bundle records and verifies against the certificate. The copy holds no revocation file that the bundle does not list. | step 1 or step 7 failed |
| 7 | The trust files | The personal set is judged: `root.json` is the one that the record of the adoption lists, the newest trust set is the one that the newest record lists, and they agree with each other and with the certificate. No file stands under `roots/` that no record lists. | step 1 failed |

A step that cannot run is reported `not-run`, never `passed` ([principle 4](/principles/)). **The check exits 0 only when every step ran and passed, or did not run and was accepted by its number.** An acceptance of a step that did run changes nothing, and the output says so.

A plain run today needs `--accept-not-run 3`, because step 3 is not built, and `--accept-not-run 2` when it has no `--expect-last`. A script that runs the check in CI on a test key passes `--accept-not-run 2 --accept-not-run 3`; with `--expect-last` it passes `--accept-not-run 3` only.

A wrong passphrase is exit 4, with no retry. Once one file of the copy has opened under the passphrase, another file that does not open is a fault of that file (step 5 or 6 fails, exit 3), not of the passphrase.

### A key that you ended

[`ritueel revoke KEY --key-dir DIR`](/reference/cli/#end-the-main-key-that-you-brought-along) ends the main key that you brought along. It stays revoked for ever, and that is no fault of the copy. So step 4 does not fail because the key is revoked, and it does not look at the end date. The other steps are as before.

After the steps the check says that the key is ended, with the reason, and what the copy is for: the key file, which holds the old main key, and the revocation files. **The copy opens no old mail**, because the key file holds no key for mail. For old mail, keep the old day-to-day cards, and the old encryption key where you have it: in your GnuPG, in an exported file, or in a backup in the bundle.

A key that is revoked and that no `revoke` in this bundle ended still fails step 4.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Passed. |
| 1 | Failure: the bundle folder cannot be opened, the passphrase could not be read, its entry was interrupted, a file could not be read, or the report could not be written. |
| 2 | Usage error: a flag given twice, an argument, no `--key-dir`, a digest that is not 64 lower-case hexadecimal digits, a step number outside 1 to 7, or no source of the passphrase. |
| 3 | Not passed: a step failed or did not run and was not accepted, or the bundle is not one that the check applies to. The reasons are in `reasons`. The report says `failed` or `incomplete`. |
| 4 | Refused by the key store: a wrong passphrase (`wrong-passphrase`), or a key directory that is refused, that cannot be read, or that holds the bundle or lies in it (`key-dir`). |

Every run that does not reach the verdict `passed` tells the person to keep the original key in their own OpenPGP program until a copy has passed the restore check, whatever its exit code but 2: a usage error carries no advice. The advice follows the verdict about the copy. A copy that passed but whose report could not be written is exit 1 without the advice. The advice is said on standard error and in the `advice` member of the JSON object; for exit 1 it is also in the text of `error`; and a run that reached its steps says it after the lines of the steps. The lines of the steps are on standard output, and with `--output json` the object has the members `steps`, `verdict`, `report`, `advice`, `fingerprint` and `last_record_sha256` ([the output](/reference/cli/#machine-readable-output)).

### What the check proves, and what it does not

It proves that **the key file of this copy opens under the typed passphrase and is the adopted key**, and that **each revocation file is the recorded one and is valid for this certificate**.

It does not prove:

- That two copies are the same. Run the check on each copy.
- That another copy opens with the same passphrase.
- That the original key may be deleted. The person decides. The check never says so.
- That another program or a keyserver accepts a revocation.
- The health of the medium that holds the copy.
- That the machine was clean.
- That the key directory holds nothing else. A file that is not a revocation file by its name is not judged.
- That the history was not rewritten whole. A chain that was rewritten as a whole is noticed only with `--expect-last`, the digest kept apart.

### The report

Every run that reaches a verdict about the copy writes one file into the bundle, `drills/<time>-restore.json`, and prints the line `Report written: drills/<name>` (the member `report` in JSON). `<time>` is the `started_at` of the report as `YYYYMMDDThhmmssZ`. The folder `drills` is made when it is missing. The `outcome` of the report is `passed` (exit 0), `failed` or `incomplete` (both exit 3); the member `verdict` of the JSON object of the command is `passed` or `not-passed`.

No report is written when no verdict was reached: a bundle with nothing to check (`not-personal`, `no-adoption`, `record-not-judged`), exit 4 (a wrong passphrase, a refused key directory), a failure that ends the run before the verdict, and a usage error. Nothing else is written, and the copy is never written.

A report is never overwritten. A second run that starts in the same second is exit 1, "a report of that name exists already". When a report cannot be written, the run is exit 1 and still says the verdict: "the copy passed the restore check, but no report was written: WHY" or "the copy did not pass the restore check, and no report was written: WHY", with the advice for a copy that did not pass. WHY is one of three phrases: "a report of that name exists already", "the bundle folder cannot be written to" and "the report could not be written". The last also stands when the program cannot describe itself for the member `ritueel`: then no report is written.

The report is one canonical JSON object ([the common rules](/reference/ceremony-record/#common-rules)). It is not part of the hash chain and not a ceremony record: a drill signs nothing. The holder commits it in their own repository ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 26).

| Member | Meaning |
|---|---|
| `version`, `kind` | `1`, and `restore` (a walk-through writes its own kind, below). |
| `started_at`, `finished_at` | UTC. |
| `ritueel` | The copy of ritueel that made the report: `{ "version", "os_arch", "sha256" }`: the version, the system and architecture, and the SHA-256 of the file of the running program. It is the same member as in [the plan](/reference/ceremony-record/#the-plan). |
| `fingerprint`, `last_record_sha256` | The adopted key and the newest ceremony record that the check read. Both, or neither: they are written only when the state of the adopted key was read and verified. |
| `steps` | Seven objects, one for each step: `{ "n", "name", "result", "started_at", "duration_ms", "reasons", "accepted" }`. `result` is `passed`, `failed` or `not-run`; `reasons` are the codes of a step that did not pass, and are left out for a step that passed; `accepted` is there, as `true`, for a `not-run` the holder accepted. A step that did not run has `duration_ms` 0. |
| `outcome` | `passed`, `failed` or `incomplete` (nothing failed, something did not run and was not accepted). |

The report holds no secret, no revocation signature, no path and no free text. It proves nothing by itself: anyone who can write into the bundle can write such a file. To know that a copy is whole, run the check again. `status` reads the reports for [the date when a drill is due](/reference/drill/#when-it-is-due).

## Walk-throughs

A walk-through is a guide that can also be run as a script ([record 0007](../decisions/0007-changing-and-losing-a-root.md), rule 24). It lives in the ritueel repository under `drills/<name>/` with three files that call only public commands:

| File | Does |
|---|---|
| `setup.sh` | Makes the starting state on test keys: a scratch bundle with its `ritueel.yaml`, test roots, and the intermediates the drill needs. |
| `run.sh` | Runs the steps of the guide. With `--cards` it pauses at each prompt and each touch, on rehearsal cards named in the environment by serial. |
| `check.sh` | Checks the end state, and writes `drills/<time>-<name>.json` with the duration of every ceremony, taken from the `started_at` and `finished_at` of the ceremony records. |

The drills, in the order they are built: the lost-card drill, which is the adoption drill ([issue #48](https://github.com/truvity/ritueel/issues/48)) (two root keys and an intermediate, a card out of use, `revoke`, a key added to the wanted root file, a yearly re-certification), a routine yearly renewal, an expiring root key with an overlap, a stale root list, and one for each transition guide ([issue #19](https://github.com/truvity/ritueel/issues/19)).

- **CI runs every drill with test roots** (`--test-root`) and fails when a drill's check fails. The scripts are not built. The restore check of a copy of a key directory is: a CI run of it today passes `--accept-not-run 2` when it has no `--expect-last`, and `--accept-not-run 3`, because step 3 is not built.
- **A drill never needs a real key or a real account.** The scripts use test roots, or rehearsal cards (the `rehearsal` kind) chosen by serial from the environment; a card that is not registered as a rehearsal card in the drill's own bundle is refused.
- **A drill on rehearsal cards runs once**, by the holder, and its report says how long each step took.

## When it is due

Once a year, with the yearly ceremony, and after any change to where the bundle or the revocation signatures live. `status` raises a notice (exit code 10, kind `drill`) for a personal bundle, and it is not built for another bundle. For a key that [you ended](#a-key-that-you-ended) no check is due, and `status` asks for none: its key file signs nothing any more and opens no old mail. You can still run the check. The notice is `restore-check-old` when the clock is after the date 13 calendar months after the newest report that counts, `restore-check-missing` when none counts and the clock is after the date 13 calendar months after the adoption, `last-restore-check-not-passed` when a newer report for this key is `failed` or `incomplete`, and `drills-unreadable` when the folder `drills/` cannot be read: then no restore check is judged. With a clock more than 24 hours before the adoption no date is judged, and the finding is `clock-before-adoption` (critical). A report counts only when it is a valid report file, its outcome is `passed`, its `fingerprint` is the adopted key's, its `last_record_sha256` is a record of this bundle, and it did not finish after the clock. A report file proves nothing by itself: `status` speaks of the newest report file in the bundle, not of a good copy. The yearly rhythm is ritueel's own policy, chosen to match the yearly ceremony. The card check and the proof of life every six months are a rule of [record 0007](../decisions/0007-changing-and-losing-a-root.md) (rule 26) that no command runs yet; they are not drills, and the restore check stays yearly.

## Follow-ups

- The restore check of a company's roots, and the `status` notice for a company's bundle ([issue #68](https://github.com/truvity/ritueel/issues/68)).
- The drill scripts and the CI job ([issue #20](https://github.com/truvity/ritueel/issues/20)).
