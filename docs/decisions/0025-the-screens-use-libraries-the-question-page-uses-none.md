# 0025 — The screens of the app use MUI and Tailwind CSS, and the page that asks for a PIN uses no outside library

**Status:** Accepted
**Date:** 2026-12-30

## Decision

1. The app's screens are built with MUI and Tailwind CSS, in the look accepted on 30 December 2026. This carries rule 16 of [record 0010](0010-the-engine-the-process-and-the-page.md) over to the screens of [record 0018](0018-ritueel-is-used-wholly-in-its-app-or-on-the-command-line.md).
2. The page that asks for a PIN or a passphrase uses no outside library. This amends rule 16 of record 0010.

## Why

Proposal: [#241](https://github.com/opwerm/ritueel/issues/241).

- A person works with the screens by keyboard, by screen reader and on a phone. The parts of a library that many people use are tested for that.
- A PIN and a passphrase are the only secrets that a person types. The less code runs on that page, the less there is to review, and an update of a library cannot change it.

## What it costs

- Two ways to build a page. "Try it" on the site shows both kinds with the libraries, because nothing secret is typed there. The page that asks repeats the colours and the type of the theme, so a test must hold both to the same values.
- About 60 kB more to load for the app and for "Try it".
- The screens keep a policy that allows styles written at run time. Scripts stay limited to files of the app itself.

## Roads not taken

- **The libraries on every page.** One way to build, but more outside code beside a secret.
- **Own styles on every page.** Less to load, but every part would be our own to keep right for keyboard and screen reader.

## Not yet proven or only proposed

- **Not yet proven.** The test that holds the page that asks and the theme to the same colours and type ([#241](https://github.com/opwerm/ritueel/issues/241)).
