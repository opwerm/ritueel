# 0018 — ritueel is used wholly in its app or wholly on the command line

**Status:** Accepted; amended by 0029, 0037, 0039
**Date:** 2026-12-30

## Decision

1. ritueel has two complete ways: the app and the command line. Each serves a goal from the first question to the last step, and never sends the person to the other. One engine does the work of both. This replaces rule 1 of [record 0010](0010-the-engine-the-process-and-the-page.md).
2. Both lead by goals. The person agrees on the result, sees the plan in words, and is then asked for one thing at a time. The goals, the steps and their words stand once in the program.
3. The command `ritueel app` opens the app in a window of its own, and ends when the window closes. There is no process in the background. The app or the command that runs holds the lock of a bundle. This replaces rules 9 and 10 of record 0010.
4. ritueel starts the browser itself: a Chrome or Chromium that is installed for the whole computer, with an empty profile that is deleted at the end. They talk over a private channel that only this browser has. There is no port and no token. This replaces rules 6 to 8 and 14 of record 0010.
5. At each start ritueel tests what the browser really does. When a test fails, or no such browser is there, `ritueel app` says why and names the command line. The offline system has the command line only.
6. A plan is read, and a PIN, a passphrase and the final yes are given, on a question page of its own origin, written by hand and without outside code. The engine takes no answer from another page. This replaces rules 11 to 13 and amends rule 18 of record 0010, and amends rule 3 of [record 0002](0002-where-a-key-lives.md).
7. In the app the yes to a plan that signs is a typed name: the name of the root, the person or the project. The engine ties the answer to the full digest of the plan and reads the plan again before it starts. A click alone is never this yes. On the command line the first eight characters stay. This amends rules 9, 13 and 14 of [record 0005](0005-a-ceremony-and-where-it-runs.md).
8. The ceremony record says in which way the yes was given. The record file gets a new version for it, because version 0.2.0 knows only the words `typed` and `flag`.
9. The protection of [record 0017](0017-a-command-that-opens-a-secret-protects-its-memory.md) covers every process of the browser that ritueel started. ritueel sets and checks this itself, which amends rule 9 of record 0017. While it cannot be shown to hold, no secret is asked for.
10. After the person agreed on the result, ritueel writes the wanted files itself. A person may still write them by hand. This amends rule 5 of [record 0006](0006-bundle-history-and-trust-files.md).
11. A step opens only the cards that it names, and finds them by serial number. A card that is newly plugged in is asked for its serial number once. This amends rule 18 of [record 0008](0008-a-persons-own-key.md).
12. A YubiKey has three PINs: for websites (from 4 characters), for day-to-day GPG keys (6 to 127, letters too), and for the main and root keys of a root card (6 to 8). ritueel sets each of the last two that a new card needs, as the person chooses it, and never the first. It keeps no PIN after the step that asked for it. This replaces rule 5 of record 0010 and amends rule 14 of [record 0003](0003-root-cards.md).
13. A link to a web page opens in the person's normal browser, never in the window. The app page asks for a link by its name. The program holds the addresses and shows them. The window itself reaches no network.
14. Copying is allowed only on the page of the finished public key, and only after a test shows that the question page stays closed to it. That page is a document of its own. No page may read the clipboard. Elsewhere a command is typed, saved as a text file, or copied from the guide in the normal browser.
15. No step asks for a second device. ritueel advises the person to compare the fingerprint on another computer before others rely on it. This amends condition (4) of rule 23 of record 0005.
16. When a step stops, ritueel says first what is unchanged, then what to do, then a short code. Both ways use the same code and the same help address.
17. The page "Try it" on the site is the same app with made-up cards. It marks what is not built. This replaces rule 19 of record 0010.
18. A question names the PIN and the card, such as "the GPG PIN of day-a", and says that it is not the PIN for websites. It takes what that PIN takes. When the length cannot be right, ritueel says why and spends no try.

## Why

The first page led to a terminal for every PIN and every yes. The maintainer tried it and got lost between the two.

The old rule kept secrets out of the page because an extension or another web page could read or click there. A browser that ritueel starts with an empty profile has no such extension and no other page, and a private channel leaves no door for another website. A program that already runs as the same person can take a PIN in either way, so the terminal did not protect against it.

A link that the app page could write itself would be a way out for whatever that page knows.

Most people know only the PIN for websites. Typed in the wrong place it can spend a try, and three wrong tries block a PIN.

Proposal: [#232](https://github.com/opwerm/ritueel/issues/232).

## What it costs

- A very large program, the browser, stands between the person and the engine when a PIN is typed.
- ritueel must keep the memory of a program that it did not write out of swap and out of crash files.
- There is no app with only Firefox, with a browser from a sandbox store, or where an administrator sets rules for the browser.
- A new browser version can close the app until ritueel follows.
- Two complete ways must be tested, and the app needs a security review before the first real card.
- A pasted PIN leaves copies in the memory of the browser.
- The person has more than one PIN to keep.
- Version 0.2.0 refuses a history that holds a record of the new version.
- A computer in wrong hands can show a wrong fingerprint before publishing.

## Roads not taken

- **The page explains and the terminal acts.** The smallest risk, but the person has two leaders and gets lost.
- **A page in the person's own browser, with a PIN field.** Nothing to start, but every extension there could read it.
- **A desktop program with its own browser inside.** The same window everywhere, but over 100 MB more, and ritueel would have to update a browser.
- **A native window without a browser.** A small trusted part, but no usable screen reader support was found without giving up the one static program.
- **The first eight characters typed in the app too.** The same rule in both ways, but copying characters from the same window proves little.
- **A tick box and a button as the yes to a plan that signs.** Fewer key presses, but it is given without reading.
- **Web pages inside the window.** The person stays in one place, but the window would need the network, and a foreign page would stand beside the question page.
- **Copy buttons on every page.** Handy for addresses, but each page with that power is one more place where a hostile script could use it.
- **One PIN for everything on a card.** One thing to remember, but the card has three, with different lengths, and only the maker's own tools could keep them the same.
- **Numbers only, 6 to 8, for every PIN.** One rule on every screen, but it refuses a GPG PIN with letters that a card already has.
- **A step that compares the fingerprint on a phone.** It would catch a lying computer, but the maintainer's phone did not read the code, and nobody knew where to keep the result.
- **No app at all.** Nothing to protect, but most people would not finish.

## Not yet proven or only proposed

- **Not yet proven.** The app on a visible desktop, with Wayland and with a screen reader ([#9](https://github.com/opwerm/ritueel/issues/9)).
- **Not yet proven.** A whole ceremony in the app with real cards ([#9](https://github.com/opwerm/ritueel/issues/9)).
- **Not yet proven.** That one page can copy while the question page and the other pages cannot (rule 14). Today the window takes the clipboard from every page ([#9](https://github.com/opwerm/ritueel/issues/9)).
- **Not yet proven.** That the program can open the normal browser from its protected process, on the common desktops (rule 13) ([#9](https://github.com/opwerm/ritueel/issues/9)).
- **Not yet proven.** Setting the PIN of a root card or a day-to-day card from ritueel, with a stop in the middle (rule 12) ([#3](https://github.com/opwerm/ritueel/issues/3)).
- **Proposed.** Opening a key file with a passkey on a root card (record 0002, rule 19) would ask for the PIN for websites of that card, of six characters or more. It is not built. When it is, the question has to say so, against the words of rule 18 ([#3](https://github.com/opwerm/ritueel/issues/3)).
- **Proposed.** A word that only the question page shows, so that a person can tell it from a false one ([#9](https://github.com/opwerm/ritueel/issues/9)).
