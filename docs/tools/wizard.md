---
title: The wizard
description: The guided mode in the terminal guides a ceremony and leaves the PIN and the touch on the card. A read-only page on localhost shows the same ceremony.
sidebar:
  order: 2
---

:::caution[Replaced]
This page is the earlier design of [record 0010](../decisions/0010-the-engine-the-process-and-the-page.md), and it was not built as written. [Record 0018](../decisions/0018-ritueel-is-used-wholly-in-its-app-or-on-the-command-line.md) replaced it with the app and guided goals in the terminal. Both come with the next version.
:::

Some people prefer a page to a terminal, and a ceremony is easier to follow when each step is shown with its explanation next to it. The read-only page does that. The wizard is the guided mode in the terminal, a front end that keeps you in charge.

## What it is

- **A face of the same engine.** The command line, the guided mode and the page are three faces of one engine, and the command line and the page use one API of one ritueel process. The wizard asks the ceremony engine for the plan and shows it. It does not sign, verify or record by any code of its own ([principle 14](/principles/#the-principles)). The process behind them is started by the first command that needs it, and is not a system service ([the process](/reference/wizard/#the-ritueel-process)).
- **In the terminal, or in a browser.** The guided mode asks line by line in plain text, so a screen reader and a log both work; there is no full-screen interface, and the program is not installed as a service. The page is a read-only view served by the program on your own computer, only while you use it, beside the guided mode.
- **The user is in charge.** Nothing happens without your confirmation. The PIN is typed at the terminal and goes to the card, and the touch is a touch on the card. The page never sees either.

## What the page may and may not do

| The page may | The page may not |
|---|---|
| Show the plan, the facts about each key, and the teaching text for the step. | Confirm, sign, create or delete anything: the page has no such control. |
| Later, take a form and leave an inert proposal; the first build has no write. | Ask for, receive or show a PIN, a passphrase or a key. |
| Show progress, the record and what outsiders will see. | Load anything from outside your computer. |

The confirmation of every irreversible step is given in the terminal, or by the touch on the card, never by a click in the page. History shows the plan and its digest, to compare, and the page shows the command as text, without the digest (a person could paste it without reading). You type the first eight characters of the digest in the terminal. The page does not make a plan and does not save one: `ritueel apply` makes it, and `ritueel apply --plan-only` writes it, so that you can run it on your workstation or boot the offline system and run it there. A key that can be copied is used only in the offline system; a key that cannot be copied may also be used on your workstation, and a cloud root always is, because the offline system has no network. The optional last step of a change to an OpenPGP key, the keyserver upload, is shown in the page with its command and done in the terminal after a typed confirmation: there is no button. A test root may use the workstation or a rehearsal card. You give the confirmation in the terminal.

## Security rules

The page is served by a program on your computer that sits beside the ceremony engine, so it is built to be hard to reach from anywhere else, including from another page open in the same browser. It is read-only, and it never sees a secret.

1. **It listens on 127.0.0.1 only,** and refuses to start on any other address.
2. **On one fixed port,** the same one the command line uses (7488).
3. **With a one-time token** in the address it prints. A request with no token and no cookie is refused, and the token works once: the first request that carries it gets a cookie.
4. **It checks the Host and Origin headers** of every request against its own address and port. This stops a web page you visit from talking to it, including by a trick that points a hostile name at your own computer (DNS rebinding).
5. **It loads no remote assets:** no web fonts, no scripts, no images from other sites. The page works with the network cable out.
6. **It sends a strict Content-Security-Policy** that allows its own files only for scripts, images and connections. The page's component library may write styles inline; scripts may not.
7. **Every irreversible step needs confirmation in the terminal or by touch.**
8. **No telemetry,** and no network call other than the ones a ceremony itself needs.

Each rule has a test in the test plan for the page: a request with the wrong token, Host or Origin is refused, and the page loads nothing when the network is blocked. [The reference](/reference/wizard/#the-web-page-the-security-profile) lists the rows, and [the research](/research/local-wizard-threats-2026-11-01/) the threats behind them. Two threats stay: another program of yours on the same computer can reach a local port while the page is open, and a browser extension can read the page. Use a clean browser profile, and remember that nothing irreversible can be done from the page.

## What it drives

The ceremonies and the checks: adopting the roots, the renewals of the yearly ceremony, intermediates, a change of the keys of a root, the trust files, the drills and a person's own key. It does not prepare a card or change a PIN; it names the guide for those. Publishing a key is a separate command after a ceremony; the page shows the step and its command ([the list](/reference/wizard/#what-the-guided-mode-and-the-page-drive)).
