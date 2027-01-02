# Architecture decisions

One record per decision that shapes ritueel from the outside: what a user must do, what a key store must provide, what the hand-off with another system carries.
A record says why the thing is shaped the way it is, what else was weighed, and what follows.
Explanation pages describe the target state and say what is built. When a page and a record disagree, the record is the reasoning and the page is fixed.

How a decision is made is in [GOVERNANCE.md](../../GOVERNANCE.md).

## Numbering

Numbering starts at `0001`. `0000` is the [template](0000-template.md).

## Files

A record is `NNNN-short-title-in-kebab-case.md`. Numbers are taken in the order pull requests open. After the first release a number is never reused, even for a rejected record. A record has no history section; earlier versions are in the git history.

## Format

Every record has these parts, in this order:

- **Status.** One of `Proposed`, `Accepted`, `Rejected`, `Superseded by NNNN`, or `Accepted; amended by NNNN`. When several records amend one, the line names them all in rising order with a comma, such as "amended by 0014, 0021".
- **Date.** The day the record was accepted. Until the first release the text may change after that day; git has the dates of the changes.
- **Decision.** Numbered plain sentences, one rule each, in the active voice. No sub-headings, tables or code blocks: an exact format is only named and linked to its reference page.
- **Why.** The reasons, in a short paragraph or a few bullets.
- **What it costs.** What gets harder, what must follow. Include costs.
- **Roads not taken.** One line for each other option that was weighed: what it would have given, what it costs, and why it lost. This part is required.
- **Not yet proven or only proposed.** `None.`, or bullets that start `**Not yet proven.**` (decided, waits for a test on a card or an account) or `**Proposed.**` (not decided), each ending in the issue that carries it. A point whose answer could change a numbered sentence is moved here.

## Rules

- **One decision per record.** Keep it short: the aim is 900 words for Decision, Why and What it costs together, and the checker allows 1,100. Measurements are cited, not reproduced: they live in dated pages under `docs/research/`. Formats and command tables live under `docs/reference/`.
- **Accepted means decided.** The numbered sentences of an `Accepted` record are decided. A point that is decided but waits for a test, or that is only proposed, sits in its own section with its issue and does not keep the record `Proposed`; an `Open` heading does.
- **Design phase: rewritten in place.** Until the first release of ritueel, the maintainer may have a record rewritten, merged with another, renumbered or removed, so that the set stays small and current. The earlier text stays in git history.
- **After the first release: append-only.** A changed mind gets a new record that supersedes the old one. The old record's status line changes to point at the new one, and its body stays. Typos and links may be fixed in place.
- **Public means generic.** A record names no private deployment, account, hostname, ticket or person other than the maintainer. Use neutral examples.
- **Draft ADRs are internal.** Reasoning starts in internal discussion. Only the final record is written here, once the maintainer has decided.
- **Standards.** A deliberate deviation from a standard ritueel follows needs a record.
- **Scope.** New product scope, and changes to the design model, need a record.

## Index

| ADR | Decision | Status |
|-----|----------|--------|
| [0001](0001-what-ritueel-is.md) | ritueel keeps roots and teaches how; systems that issue every day keep intermediates | Accepted; amended by 0019, 0022, 0023, 0031, 0037, 0039, 0041 |
| [0002](0002-where-a-key-lives.md) | A key is born in its key store and never leaves it; a key file opens with a passkey on a card named for it | Accepted; amended by 0018, 0019, 0024, 0026 |
| [0003](0003-root-cards.md) | Root keys live on two independent root cards laid out as six rows of four slots | Accepted; amended by 0018, 0019, 0026, 0037 |
| [0004](0004-the-cloud-root.md) | Cloud keys are replicated keys in an account the holder chooses, one for each kind of root, created or adopted | Accepted; amended by 0019, 0032 |
| [0005](0005-a-ceremony-and-where-it-runs.md) | A ceremony applies what is wanted and not applied yet, in one act; a key that cannot be copied may be used on the workstation | Accepted; amended by 0018, 0019, 0022, 0024 |
| [0006](0006-bundle-history-and-trust-files.md) | A bundle is for one organisation or one person; a person writes only wanted files, its history is write-once and its trust files are numbered sets | Accepted; amended by 0018, 0020, 0024 |
| [0007](0007-changing-and-losing-a-root.md) | A root changes by add, overlap, retire and revoke; revocation material and a drill prove the way back | Accepted; amended by 0019, 0036 |
| [0008](0008-a-persons-own-key.md) | A person uses OpenPGP as their own key, an adopted primary first and card-born primaries later | Accepted; amended by 0018, 0019, 0022, 0026, 0027 |
| [0009](0009-release-keys-and-the-keyring.md) | Release keys are the root primaries; the keyring is a file that ritueel makes and a pipeline packages | Accepted; amended by 0019, 0031, 0032 |
| [0010](0010-the-engine-the-process-and-the-page.md) | One engine with three faces, one process on one fixed port, and a page that cannot confirm anything | Accepted; amended by 0018, 0022, 0025 |
| [0011](0011-publishing-and-what-to-do-after-a-ceremony.md) | ritueel changes only your bundle, sends out only a public OpenPGP key, and prints what to do after a ceremony | Accepted; amended by 0014, 0021, 0024 |
| [0012](0012-key-stores-come-from-atoom.md) | Key stores come from the shared library atoom, linked into the one executable; a person's keys in a key file are the one exception | Accepted; amended by 0030 |
| [0013](0013-an-agent-may-merge-for-the-maintainer.md) | An agent that works for the maintainer may merge a pull request when its checks pass; the maintainer keeps scope, records, governance and releases | Accepted |
| [0014](0014-ritueel-knows-two-keyservers.md) | ritueel knows two keyservers, a list of your own replaces them, and a person confirms every send | Accepted; amended by 0021 |
| [0015](0015-a-backup-recovery-key-is-a-pair.md) | A backup recovery key is a pair: P-384 on a card and ML-KEM-1024 on paper; three pairs, each opens a backup alone | Accepted |
| [0016](0016-a-closed-backup-of-a-bundle.md) | A backup of a bundle is one closed file that its storage cannot open, with one copy outside every service and outside the house | Accepted |
| [0017](0017-a-command-that-opens-a-secret-protects-its-memory.md) | A command that opens a secret protects its memory first, or does not run | Accepted; amended by 0018, 0034 |
| [0018](0018-ritueel-is-used-wholly-in-its-app-or-on-the-command-line.md) | ritueel is used wholly in its app or wholly on the command line | Accepted; amended by 0029, 0037, 0039 |
| [0019](0019-a-gpg-key-and-a-certificate-root-are-two-ways.md) | A GPG key and a certificate root are two ways, and a main key lives in one place that can change | Accepted |
| [0020](0020-a-list-of-owners-and-cards-in-the-persons-own-folder.md) | ritueel keeps a list of owners and cards in the person's own folder, and the bundles stay the truth | Accepted; amended by 0028, 0034, 0037, 0038, 0042 |
| [0021](0021-ritueel-shows-where-a-public-key-is.md) | ritueel shows where a public key is, sends it after one yes that names every server, and looks for copies only when asked | Accepted; amended by 0034 |
| [0022](0022-the-commands-follow-the-goals.md) | The commands follow the goals, and the present commands stay below them for scripts | Accepted; amended by 0037, 0039 |
| [0023](0023-the-site-has-one-menu-and-leads-to-the-goals.md) | The site has one menu and leads to the goals | Accepted; amended by 0041 |
| [0024](0024-ritueel-also-signs-a-plain-request.md) | ritueel also signs a plain request for an intermediate, within limits that the person sets | Accepted |
| [0025](0025-the-screens-use-libraries-the-question-page-uses-none.md) | The screens of the app use MUI and Tailwind CSS, and the page that asks for a PIN uses no outside library | Accepted |
| [0026](0026-one-passphrase-for-the-sealed-files-of-an-owner.md) | One passphrase locks the sealed files of one owner, and the app holds it only while a plan runs | Accepted |
| [0027](0027-a-first-gpg-key-starts-on-cards.md) | A person without an old GPG key starts with two main keys on cards | Accepted |
| [0028](0028-an-unfinished-plan-is-kept-in-the-owners-folder.md) | An unfinished plan is kept in a small file in the owner's folder, and nothing rests on it | Accepted |
| [0029](0029-the-e-mail-address-as-the-yes.md) | When the question page cannot show a name, the person types the e-mail address | Accepted |
| [0030](0030-a-real-key-in-a-locked-file-waits-for-a-driver-of-atoom.md) | A real key in a locked file waits for a driver of atoom that locks its key file | Accepted |
| [0031](0031-ritueel-itself-signs-a-release-with-a-signing-key-in-the-cloud.md) | ritueel itself signs a release with a signing key in the cloud | Accepted |
| [0032](0032-the-roles-of-a-cloud-account-of-one-person.md) | A cloud account of one person has the roles of a company's, and the role that makes a signing key signs with it once | Accepted |
| [0033](0033-a-signed-intermediate-in-version-2-of-the-plan-and-the-record.md) | A signed intermediate is written in version 2 of the plan and the record, under fixed names | Accepted |
| [0034](0034-three-sentences-of-records-0017-0020-and-0021-are-corrected.md) | Three sentences of records 0017, 0020 and 0021 are corrected | Accepted |
| [0035](0035-a-person-replaces-their-main-keys-in-the-same-bundle.md) | A person replaces their main keys in the same bundle, one replacement at a time | Accepted |
| [0036](0036-one-root-card-may-sign-every-year.md) | One root card may sign every year, and the other one is the spare | Accepted |
| [0037](0037-ritueel-shows-one-card-and-empties-a-part-of-it.md) | ritueel shows one card, tests and changes its PINs, and empties a part of it | Accepted; amended by 0039, 0042 |
| [0038](0038-a-person-picks-among-new-cards-and-gives-each-one-a-look.md) | A person picks among several new cards, and gives each one a look | Accepted |
| [0039](0039-ritueel-sets-up-a-security-key-for-the-logins-of-an-ordinary-person.md) | ritueel sets up a security key for the logins of an ordinary person | Accepted |
| [0041](0041-the-site-teaches-first-and-is-entered-by-five-doors.md) | The site teaches first, and a reader enters it by five doors | Accepted |
| [0042](0042-a-person-marks-a-card-that-is-never-emptied.md) | A person marks a card that is never emptied | Accepted |
