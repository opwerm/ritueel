# 0010 — One engine with three faces, one process on one fixed port, and a page that cannot confirm anything

**Status:** Accepted; amended by 0018, 0022, 0025
**Date:** 2026-11-13

## Decision

1. ritueel is a Go command-line tool with one ceremony engine and three faces: the command line, a guided mode, and a read-only local page on localhost served by the same binary. The one write the page can cause is in rule 12.
2. The guided mode asks line by line in plain text, does not depend on colour, and refuses to run without a terminal. There is no full-screen terminal interface, and the program is not installed as a service.
3. The wizard is the guided mode of the command line: a front end over the plan. It builds the options of a command, asks the engine for the plan, shows it with its digest and hands the confirmation to the terminal. It has no code that builds a request, a plan or a signature, and every step prints the equivalent command line. A test runs a wizard session, runs the printed commands and compares plans and ceremony records.
4. The explanation of each step is written once, in one catalogue read by both the guided mode and the page, and names the Learn page that holds the reason. A command whose catalogue text is missing fails the wizard's test.
5. The guided mode drives the ceremonies and the checks. Preparing a card and changing a PIN are the holder's, not the guided mode's; it names the guide for them.

6. The command line and the page call one API of one ritueel process, written in Protobuf and served with ConnectRPC (package `ritueel.local.v1alpha1`, in `proto/`); the page is in `ui/`. The process is the same program as the command line. The first command that needs it starts it in the background, and the command line then talks to it. It serves both faces on one fixed loopback port: localhost, one number for ritueel. The number is 7488; the IANA registry lists 7479 to 7490 as unassigned.
7. A full-rights token, read from a file only the user can read, is for the command line. A page-rights token is for the browser and is used once; it can call only the reads and the one write of rule 12. No call that confirms, signs, creates a key or runs a ceremony is open to it.
8. Every request is checked for its Host and Origin. Before the command line sends a confirmation or a PIN, the listener proves that it knows the secret in the token file.
9. There is one exclusive lock per bundle. The running ritueel process holds it. No command holds it on its own, and no file in the bundle is the lock.
10. The process is not a service: not installed as a system service, never started at login or boot, never surviving logout or reboot. It keeps no ceremony state; every call reads the bundle again. It ends after 15 minutes without a call, at once on a stop command, and at logout or reboot; a running ceremony is never cut by the timer. It keeps nothing secret between calls, never keeps a PIN, and holds no card between calls.

11. The page has no control that confirms a plan, signs, creates or deletes, and never sees a secret, PIN, passphrase or key. It has four entries: To do (the home, with the findings as its second tab), Inventory (one screen with three views, by card, by root and by date, and one panel), History and Trust set. History shows the plan and its digest, says "type the first eight characters in the terminal", and shows the ceremony's state as of the page's last read. The page has no wizard and makes no plan: `apply` makes it, in the terminal. The page shows the command as text, without the digest in it. No API call has a field for a secret, PIN or passphrase.
12. The one write the page can cause is an inert proposal: a person fills a form, and the page leaves a file that nothing acts on. The person accepts it in the terminal by typing the first eight characters of its digest. The first build of the page has no write; the form comes later.
13. The flow of a change has four steps. The person fills a form in the page, and the page leaves an inert proposal (rule 12). In the terminal the person accepts it by typing the first eight characters of its digest. Then `apply` makes the plan, and the person types the first eight characters of the plan's digest. Last, the person gives the PIN and the touch where the key store asks for them. On the workstation the page shows the progress; for a key that can be copied the run is in the offline system, with no page and no network, so the progress is in the terminal. The keyserver upload that may follow is shown and done as [record 0011](0011-publishing-and-what-to-do-after-a-ceremony.md), rule 5, says. The page never confirms or runs a ceremony and never sees a secret.
14. The page follows the security profile on [its reference page](/reference/wizard/#the-web-page-the-security-profile), with a test for each row. It binds only the IPv4 loopback literal (127.0.0.1) on the one fixed port, takes a one-time page-rights token as a cookie, checks Host and Origin, embeds its assets under a strict content security policy and has no telemetry. Every irreversible step is confirmed in the terminal or by touch, never by a click alone. The page session ends. The program prints the address and does not start a browser.
15. The security note of every pull request that changes the page cites the profile row it touches. The page is a security-critical component with its own tests and no second ceremony code.
16. The page is a single-page application in React and TypeScript with MUI and Tailwind CSS, built with Vite from a lock file (`ui/package-lock.json`, versions pinned exactly), built in CI and embedded in the program as static files. Nothing is remote, there is no inline script, and scripts come only from `'self'`. `style-src` allows `'unsafe-inline'` because the component library writes styles at run time; `script-src` never does, and the policy stays free of hashes.
17. Protection: a lock file; a generated client committed and diffed by `just proto-check`; a `ui` job in the checks; a source scan for innerHTML, eval, fetch, XMLHttpRequest, sendBeacon, WebSocket and remote URLs; a test that hostile strings (bidirectional override, joiner, control characters) reach the markup only as visible U+XXXX escapes; a check of the built files for any remote host or fixture; a headless-browser run under the site's exact headers with no console or policy violation.
18. The page is usable by keyboard and screen reader. Because a single-page application needs script, a plan is read in the terminal (`--plan-only`, the guided mode) or in the saved plan file instead.
19. The site shows a demo built from the real page in a demo mode that answers from fixtures through an in-memory ConnectRPC transport, as static files under `/demo/`, with hash routes. It has the four entries of rule 11. An action that writes is refused as "this is a demo". The demo keeps three example bundles with a switch and gets first-visit help, and its policy keeps blocking the analytics script.

20. OpenPGP packets are built with ProtonMail/go-crypto, with a small bypass that plugs a card or KMS signer into its signing path. The version is pinned, with a test that builds a certificate with a software signer and runs gpgv, sqv and a tampered control. A go-crypto upgrade is a reviewed change with its signer test, not a routine bump.
21. A card store is part of the one static executable, built with cgo off ([record 0012](0012-key-stores-come-from-atoom.md), rule 5), so software-root consumers keep a static binary.
22. ritueel's key handling, signing and revocation get review, tests on real test devices, and the rules in GOVERNANCE.md. A test that needs hardware is tagged, skipped by default, and selects its card by serial.
23. ritueel delivers one statically linked executable for Linux (copy and run, Go only, no installers), a small release signer program for CI until the requester system signs natively, and later a Go library for infrastructure code built on the same policy package.

## Why

One engine means the ceremony is tested once and the faces cannot drift apart. The confirmation stays in the terminal, because malware could confirm in a daemon or a page. A browser cannot open a Unix socket, so one fixed loopback port serves both faces.

## What it costs

- Other processes of the same user can reach the loopback port while the process runs, and a browser extension can read the page.
- A mouse user still touches the terminal for every irreversible step.
- An unaudited npm tree and a second toolchain (Node, TypeScript) sit beside Go.
- A change that starts in the page is typed twice: eight characters for the proposal and eight for the plan.

## Roads not taken

- **A web wizard that listens on the network.** It is shareable, but a network service that acts on root keys needs authentication and has a larger attack surface.
- **A wizard with its own signing code, or a separate engine for the wizard.** It gives a friendlier flow and freedom to shape the flow, but means two implementations of the ceremony to test, and they will drift apart.
- **A full-screen terminal interface.** It is nicer, but hides the transcript, defeats screen readers and cannot be tested through a pipe.
- **A desktop application instead of a localhost page.** It needs no browser, but is a large dependency, an installer to sign and a wider attack surface.
- **A ceremony service.** Several people could share a web interface, but it is a network service that holds ceremony state and acts on roots.
- **A second API only for the page (plain JSON handlers).** There is nothing to learn beyond HTTP, but two things can drift apart; one API was wanted.
- **Every command its own process, no shared API path.** Nothing lives between commands, but the command line and the page would reach one ceremony by two paths.
- **A service started at login or boot that both faces call.** It is always warm, but must be installed everywhere, outlives the person's presence and could act on roots while nobody is there.
- **A daemon with the confirmation in it.** Refused: malware could confirm; the confirmation stays in the terminal.
- **The command line over the loopback address with no token and no proof from the listener.** Simpler, but a port every local process can reach would carry the confirmation, and another local process could listen on the port first and receive the confirmation or the PIN; the chosen way adds a full-rights token in a file and the listener's proof.
- **A Unix socket for the command line, and a loopback listener for the page only while the page is used.** A browser cannot open a Unix socket, so the page needs a port anyway and there would be two doors to build and test.
- **A Save that runs the plan, or a Run button in the page.** It is the simplest flow, but any browser extension could click it, and it cannot work for a person's own key, which lives only in the offline system where there is no page.
- **The run command in the page with the whole digest in it.** One paste, but a person could paste it without reading; the typed characters are the link between the plan the page shows and the run in the terminal.
- **A wizard in the page, as a preview of `apply`, and a plan screen.** It is familiar, and the plan shows before the terminal, but it is a second place where a plan is built and a second place to test; `apply` makes the plan and History shows it (rule 11).
- **A status page as home.** It gives one verdict at once, but it repeats what the other entries hold and runs to more than two screens, and a holder opens the page to learn what to do; a to-do list is the home, with the findings as its second tab (rule 11).
- **Three screens for by card, by root and by date.** Each table has its own columns and simpler code, but there would be three entries, the chosen object is lost on a move and one key would have three layouts; one Inventory with three views and one panel was chosen (rule 11).
- **The page saves a plan.** It needs one typed confirmation, but the page would make a plan before `apply`, and `apply` is the only place that makes a plan; a hostile tab could replace the plan a person prepared for the stick (rule 12).
- **Both writes, a plan and a proposal.** Nothing is lost, but there are two writers to test and still a plan made before `apply` (rule 12).
- **No write at all: lines to paste.** It has the smallest surface and one typed confirmation, but the person must know the file and its syntax and copy text by hand into it; one inert proposal was chosen (rule 12).
- **The page writes the wanted file.** It is one step, but any script in the browser could change what is wanted; a wanted file is written by a person only (rule 12, [record 0006](0006-bundle-history-and-trust-files.md), rule 5).
- **A click to confirm protected by the token.** It is the friendliest, but any process that can read the cookie or the page, an extension included, could confirm.
- **A confirmation code shown in the page and typed in the terminal.** The thing to compare would come from a page that might be lying; the terminal prints the digest first.
- **Open the browser for the person.** It is one step fewer, but the token would travel on a command line that other processes read.
- **A hand-written page.** It had HTML templates, one stylesheet, one script and no package tree, but plain screens, a second stack beside sluis and no page that doubles as the public demo; the page uses the stack of sluis.
- **The wizard prepares the card and the account.** It gives one guided path from the box, but the tool stays out of PINs and accounts, and a wizard is no exception.
- **Upstream a signer API to go-crypto, or write the packets ourselves.** It removes the bypass, but waits on review or adds security-critical code to keep.
- **Each command holds the lock while it runs.** The lock is as short as the work, but the process keeps no ceremony state (rule 10), so a ceremony of several calls has gaps in which another command can write, and each command must take and free the lock itself (rule 9).
- **A lock kept as a file in the bundle.** It could keep out a second writer on a shared folder and does not depend on the life of the process, but a file left behind by a crash blocks the next command, the layout of the bundle has no place for it, and a join would have to skip it (rule 9).

## Not yet proven or only proposed

- **Not yet proven.** The guided mode, the step catalogue and the test that compares a wizard session with the printed commands; they come after the first signed release ([#16](https://github.com/truvity/ritueel/issues/16)).
- **Not yet proven.** A decryption with a real touch by a key that `apply` loaded through the `openpgp-card` store. The load itself worked on a rehearsal card ([2026-12-25](../research/encryption-key-on-a-card-2026-12-25.md)). The store is ritueel's own layer for the card's OpenPGP application, which opens a card over USB. `apply` uses it to make a day-to-day subkey, and that worked on a rehearsal card with touch off and with touch on (2026-12-25). The layer's own function loaded an X25519 key there ([the measurements](../research/yubikey-openpgp-touch-and-x25519-load-2026-12-25.md)). It needs no cgo and no PC/SC, so a build without cgo does not leave it out ([#18](https://github.com/truvity/ritueel/issues/18)).
- **Not yet proven.** The program side of the local page: the ConnectRPC server, the embedded build, the profile tests, and the process behind the commands ([#17](https://github.com/truvity/ritueel/issues/17)).
- **Proposed.** What happens when a process of another version answers, and how a test makes sure a process ends ([#17](https://github.com/truvity/ritueel/issues/17)).
- **Proposed.** Additions to the page's security profile: a per-session header, a Sec-Fetch-Site same-origin check, no CORS and a tighter content security policy; the reason is that cookies do not isolate by port on localhost and an extension can read the page ([#17](https://github.com/truvity/ritueel/issues/17)).
- **Proposed.** Later, in the build order: the form of the page (for example for a user ID) that leaves the proposal of rule 12, and a list of the next steps after a run in the panel of the ceremony in History; the flow itself is decided in rule 13 ([#17](https://github.com/truvity/ritueel/issues/17)).
- **Proposed.** The guided mode shows the edit of a wanted file that follows and opens `want` for the person, who saves it; it never writes a wanted file itself ([#16](https://github.com/truvity/ritueel/issues/16)).
- **Proposed.** What a proposal may hold and where it waits: the fields the form allows (the page never sees a secret, rule 11), the caps on the number and the size of proposals, and what accepting does with the text it replaces ([#147](https://github.com/truvity/ritueel/issues/147)).
- **Proposed.** Where the page says that a new name is a new key, and in which words. [Record 0007](0007-changing-and-losing-a-root.md), rule 4, decides that the page says so; the first build of the page says nothing about renaming a key ([#155](https://github.com/truvity/ritueel/issues/155)).
