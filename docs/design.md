# The design in brief

Only [a part is built](reference/cli.md#built-so-far). This page is the design as decided. What is not yet proven or only proposed is in the last section of each record, with its issue.

## The five core ideas

1. One set of ceremonies over three kinds of key store: a key file, a pair of root cards, a cloud key service. Their guarantees differ, and ritueel says how.
2. Prefer a key that cannot be copied. A root on cards or in the cloud cannot be copied, and it avoids the reboot into the offline system.
3. One bundle keeps the roots of a PKI and of OpenPGP together, with what is known about the cards.
4. Requests in, answers out. Other systems connect through files.
5. An opinionated, automated workflow: say what is wanted, read the plan of what is not applied yet, and apply it.

Decided in [0001](decisions/0001-what-ritueel-is.md) and [0005](decisions/0005-a-ceremony-and-where-it-runs.md). [How it works](how-it-works/index.mdx) draws the key and the ceremony.

## What ritueel is

- A tool for the roots of a company or of one person. Such a root is an X.509 trust anchor, an OpenPGP identity or an SSH CA, in one model.
- A teaching product first: each procedure gets a Learn page, a guide and a drill.
- Kept apart from systems that issue certificates every day. They exchange standard formats through the [hand-off contract](reference/hand-off-contract.md).
- Out of scope: online signing, leaf certificates, secret storage and staff keys.
- Changes only your bundle. The one thing it may send out is your public OpenPGP key, to two known keyservers or to your own list. For everything else it prints what to do.

Decided in [0001](decisions/0001-what-ritueel-is.md) and [0011](decisions/0011-publishing-and-what-to-do-after-a-ceremony.md).

## A ceremony

- One act, `apply`, for every key store, with the same checks and ceremony records.
- A person writes what is wanted. ritueel finds what is not applied yet each time, and `apply` plans it.
- The plan fixes every byte to sign except the new keys. The person confirms by typing the first eight characters of its digest. The page makes no plan: `apply` makes it in the terminal.
- Plans and requests are detachable: they travel by any channel, run elsewhere, and the answer returns; coming back from the stick is a `join`.

Decided in [0005](decisions/0005-a-ceremony-and-where-it-runs.md) and [0010](decisions/0010-the-engine-the-process-and-the-page.md).

## After a ceremony

- After a ceremony the optional last step for an OpenPGP key is to publish it.
- Publishing is a separate command, run after a ceremony and never inside one. It runs in a process that never opens a card and is left out of the offline build.
- A web site, a JSON Web Key Set and the public key file of your software get content and links only.
- cert-manager in a company's clusters gets its certificates from the system that issues every day.

Decided in [0011](decisions/0011-publishing-and-what-to-do-after-a-ceremony.md).

## The bundle and its parts

- A bundle is a directory of plain files for one organisation or one person. A root key is written with the bundle name, as in acme/A.
- A person writes only wanted files: `ritueel.yaml` and one file for each card, root, delegation and the user IDs.
- `history/` is write-once, one folder for each ceremony. A numbered trust set holds the root list, CA bundle, revocation lists, SSH CA key list and public OpenPGP keyring. A person's set is only their public certificate. `requests/<name>/` holds a request and its answer.
- A bundle never holds a private key in clear, a PIN the holder types, a passphrase or a revocation signature.

Decided in [0006](decisions/0006-bundle-history-and-trust-files.md).

## Where a root lives

- A key is born in its key store and never leaves it. Nothing is imported, except for a person's own key. The default algorithm is P-384.
- Backup means two independent cards or a replica. A copyable key is replaced within three years, and a root key on a card or in the cloud within 15 years.
- The accepted limit: whoever holds a root card and its PIN, or the cloud role, can sign. That lasts until the root key is revoked and the update reaches those who trust it.

Decided in [0002](decisions/0002-where-a-key-lives.md).

## Cards

- Two independent root cards: redundancy, not two-person control.
- Six rows of four slots. Row 1 is the card's own jobs; rows 2 to 6 hold one bundle's keys each. One row stays free.
- One pair serves up to four bundles. A second bundle gets its sealed copy of the card secrets by a request to the first. An occupied row nobody declared is a finding.
- Root keys always need the PIN and a touch. The touch rule is fixed at birth.

Decided in [0003](decisions/0003-root-cards.md).

## Opening a key file

- An age file with an unlock key and a recovery key for each bundle.
- The default unlock is a passkey on each card named as a way to open the file (the root cards). If that cannot be used, a key in slot 9d is the fallback. A holder without cards may use a passphrase. The recovery passphrase is the break-glass and may live in a password manager.

Decided in [0002](decisions/0002-where-a-key-lives.md).

## Where a root is used

- A copyable key is used only in the offline system; a test root is the exception. That rule is the holder's: the program checks nothing about the machine. A cloud root always runs on the workstation, because the offline system has no network.
- A key that cannot be copied may be used on the workstation, with four conditions. Each signature needs a touch. The count is stated in the plan. A failed touch is not retried. The result is checked against the plan on a second device before it is handed over or published. A cloud key has no touch; the typed digest and the role session stand in its place.
- Every ceremony record says where it ran.
- The limit: a card has no screen, so one tricked touch gives one signature that no card logs.

Decided in [0005](decisions/0005-a-ceremony-and-where-it-runs.md).

## The stick

- The offline system is vanilla AirgapOS plus one extended partition that ritueel lays out. That partition holds two parts. The files partition holds programs, bundles, and key files beside the bundles, never inside one. The trace area has no file system and holds a running ceremony's attempt and journals. The bundles on the stick carry no wanted files.

Decided in [0005](decisions/0005-a-ceremony-and-where-it-runs.md).

## The process and the page

- One process, started by the first command that needs it, serves the command line and the local page on one fixed loopback port, 7488.
- It ends after 15 minutes idle, never mid-ceremony, and keeps no PIN between calls.
- The page has four entries: To do, Inventory, History and Trust set. It never confirms or runs a ceremony; `ritueel apply` and the keyserver upload are shown as text and done in the terminal after a typed confirmation. Its one write, built later, is an inert proposal that a person accepts in the terminal with eight characters.

Decided in [0010](decisions/0010-the-engine-the-process-and-the-page.md).

## A person's key

- Every employee uses OpenPGP as their own key.
- Stage one adopts an existing primary as a software key with an expiry. Stage two follows: card-born primaries on two root cards, one published and one a standby. The adopted key vouches for the published one.
- Changing a name or address is a ceremony. A person edits the user IDs, and `apply` certifies the new one and revokes the old one as no longer valid. The key and its trust stay. For a person's own key it is part of M3.

Decided in [0008](decisions/0008-a-persons-own-key.md).

## A company's roots and a cloud root

- A root changes by adding, overlapping, retiring and revoking its keys. A compromise is answered by revocation and a transition, never a second copy.
- The cloud keys live in the holder's account, each replicated to a second Region. ritueel creates or adopts them.
- The holder supplies the roles; ritueel writes no hardware-key rule.
- An X.509 root key is not renamed: its name is inside its certificate and every intermediate names it as issuer. A new name is a new key (add, overlap, retire).

Decided in [0007](decisions/0007-changing-and-losing-a-root.md), [0006](decisions/0006-bundle-history-and-trust-files.md) and [0004](decisions/0004-the-cloud-root.md).

## Test roots and the yearly rhythm

- A test root is marked at birth, as a key file with no passphrase or on a rehearsal card. Its ceremony records are marked as test.
- A root key is valid about three years; an intermediate about 13 months, renewed by re-signing.
- Roots stay classical, P-384, until a trigger; the first post-quantum key is hybrid and joins by add and overlap. The yearly reviews of 2030 and 2035 are fixed.

Decided in [0005](decisions/0005-a-ceremony-and-where-it-runs.md) and [0007](decisions/0007-changing-and-losing-a-root.md).

## More that is decided

- Refusals come before anything is written, such as a wrong card, or a default PIN when a root key is to be born.
- Each OpenPGP primary gets revocation signatures at birth, kept apart. A drill is due yearly.
- A host refuses a lower sequence, a bad signature and an expired list. The exception to the lower sequence is a list that removes a root key and names every key it removes.
- The site publishes only a small target (`site/published.txt`).

Decided in [0001](decisions/0001-what-ritueel-is.md), [0003](decisions/0003-root-cards.md), [0005](decisions/0005-a-ceremony-and-where-it-runs.md), [0006](decisions/0006-bundle-history-and-trust-files.md) and [0007](decisions/0007-changing-and-losing-a-root.md).

## Releases

- The release primaries are the root primaries. A release is proved by a checksum file signed by a release subkey, with a keyless signature beside it.
- ritueel makes the keyring file; a pipeline packages it.

Decided in [0009](decisions/0009-release-keys-and-the-keyring.md).

## Decided, but not yet proven

These are the main points. The last section of each record has the full list.

- The passkey unlock on a root card ([0002](decisions/0002-where-a-key-lives.md#not-yet-proven-or-only-proposed)).
- Deleting one card slot, and touch always across several signatures ([0003](decisions/0003-root-cards.md#not-yet-proven-or-only-proposed)).
- That AirgapOS boots from the stick and runs a program from it ([0005](decisions/0005-a-ceremony-and-where-it-runs.md#not-yet-proven-or-only-proposed)).
- Adopting an existing cloud key against a real account ([0004](decisions/0004-the-cloud-root.md#not-yet-proven-or-only-proposed)).
- That a bundle and a trace record on a real stick survive a cut during a write ([0005](decisions/0005-a-ceremony-and-where-it-runs.md#not-yet-proven-or-only-proposed), issue #181).

## Proposed or open

The open decisions are the issues with the label [status:needs-decision](https://github.com/opwerm/ritueel/labels/status%3Aneeds-decision). Each is cited by a line of a record.

## What comes later

More key stores, a post-quantum root and a Go library. Recipes for consumers that need a change of the hand-off contract, a check of the local trust store, and calling a code host's own tool.

Listed in [the roadmap](roadmap.md#after-the-first-version).

## Sources

- This page says what the accepted decision records 0001 to 0011 in `docs/decisions/` decide. It links each record where it uses it.
- What is built is listed in [Built so far](reference/cli.md#built-so-far).

Checked against the repository: 2026-12-17.
