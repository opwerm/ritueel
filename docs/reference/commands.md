# Commands

These commands are built in ritueel 0.2.0, an unsigned pre-release for Linux. Write `ritueel --dir DIR` before a command to name the bundle folder.

## Look

| Command | What it does |
|---|---|
| `version` | Prints the version and the commit. |
| `status` | Shows your keys, their ends and what is due. |

## Make and change

| Command | What it does |
|---|---|
| `new` | Makes a bundle folder with starter files. No key, no card. |
| `new recovery-pair` | Makes a recovery pair for backups, in a locked file. |
| `apply` | Shows the plan of what you asked for, and runs it. Built in part. |
| `revoke` | Revokes a person's main key or a lost day-to-day card. Not a company's key. |
| `close` | Closes a ceremony that stopped. Not after every kind of stop. |

## Check

| Command | What it does |
|---|---|
| `check history` | Checks the records of a bundle and the files they list. |
| `check request` | Judges one certificate request of a bundle. |
| `check restore` | Checks a copy of your key folder. One of its steps is not built. |
| `check recovery-pair` | Checks that the file of a recovery pair opens. |

## For scripts and hosts

| Command | What it does |
|---|---|
| `verify root-list` | Lets a host check a signed root list and a CA bundle. |

`--output json` before a command gives one JSON object.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Done. For `status`, nothing is due. |
| 1 | Failed or stopped. |
| 2 | The command was used wrongly. |
| 3 | Refused by a check or by the policy. |
| 4 | Refused by the card, its PIN, the key folder or a passphrase. |
| 5 | Not confirmed. |
| 10, 11, 12 | `status` only: notice, alert, critical. |
| 70 | Swap was switched on while a command held a key. |

Every form, flag and output is in [the full reference](cli.md).
