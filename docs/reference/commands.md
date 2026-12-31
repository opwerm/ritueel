# Commands

These commands are built. ritueel 0.2.0 is an unsigned pre-release for Linux. A command marked "Not in 0.2.0" comes with the next version. Write `ritueel --dir DIR` before a command on a bundle folder to name it.

## Look

| Command | What it does |
|---|---|
| `version` | Prints the version and the commit. |
| `status` | Shows your keys, their ends and what is due. |
| `ritueel` | Without a command: what is left to do. <span data-until="next-release">Not in 0.2.0.</span> |
| `keys` | Shows your keys by owner. <span data-until="next-release">Not in 0.2.0.</span> |
| `cards` | Shows your cards. <span data-until="next-release">Not in 0.2.0.</span> |
| `files` | Shows your folders. <span data-until="next-release">Not in 0.2.0.</span> |

## In a window

| Command | What it does |
|---|---|
| `app` | Opens the app in a window. Test keys only, not yet with real root cards. <span data-until="next-release">Not in 0.2.0.</span> |

## One goal at a time

These ask one question at a time and take test keys on test cards only.<span data-until="next-release"> None of the first six is in 0.2.0.</span>

| Command | What it does |
|---|---|
| `keys make gpg` | Makes your GPG key on two root cards. |
| `keys make root` | Makes your certificate root on two new cards. |
| `keys sign intermediate` | Signs the request of a service. |
| `keys renew` | Renews for one more year. |
| `keys add` | Adds one day-to-day card. |
| `cards lost` | Ends the keys of a lost day-to-day card and makes a new one. |

## Make and change

| Command | What it does |
|---|---|
| `new` | Makes a bundle folder with starter files. No key, no card. |
| `new recovery-pair` | Makes a recovery pair for backups, in a locked file. |
| `apply` | Shows the plan of what you asked for, and runs it. Built in part. |
| `revoke` | Revokes a key or a lost day-to-day card. Built in part. |
| `close` | Closes a ceremony that stopped. Not after every kind of stop. |
| `keys publish` | Sends your public key to key servers, after a yes. <span data-until="next-release">Not in 0.2.0.</span> |
| `cards check-pin` | Checks a root card's PIN after a wrong one. <span data-until="next-release">Not in 0.2.0.</span> |
| `cards unlock` | Gives a locked root card a new PIN. Simulated cards only. <span data-until="next-release">Not in 0.2.0.</span> |
| `sign release` | Signs a file with a key in AWS KMS. Never run against AWS. <span data-until="next-release">Not in 0.2.0.</span> |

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
