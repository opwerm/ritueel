# 0022 — The commands follow the goals, and the present commands stay below them for scripts

**Status:** Accepted; amended by 0037, 0039
**Date:** 2026-12-30

## Decision

1. The goals of a person stand under two nouns: `ritueel keys` and `ritueel cards`. They have the names that the app uses, from the one list in the program ([record 0018](0018-ritueel-is-used-wholly-in-its-app-or-on-the-command-line.md), rule 2).
2. `ritueel` alone shows what is left to do and where to go from there. `ritueel keys` and `ritueel cards` alone show the keys by owner and the cards. These three open no key and change nothing.
3. The goals for keys are `keys make gpg|root|software`, `keys add`, `keys renew`, `keys replace`, `keys end`, `keys publish` and `keys sign intermediate`. The goals for cards are `cards name` and `cards lost`.
4. The kind of key and the place are two questions. `--place cards|cloud|file` answers the second one. What the command line does not say is asked.
5. Beside the two nouns stand `ritueel app`, `ritueel practise` for a whole goal with test keys on spare cards, and `ritueel files` for the folders, the settings and the calendar file.
6. A goal command shows the result, the plan and the steps, and asks one thing at a time, in plain text that does not depend on colour. It refuses to run without a terminal. This replaces rule 2 of [record 0010](0010-the-engine-the-process-and-the-page.md).
7. A goal command has no code of its own that builds a request, a plan or a signature. It writes the wanted files (record 0018, rule 10) and uses the same engine as the present commands. This replaces rule 3 of record 0010.
8. Each goal command ends with "Same as: …" and the present commands that do the same. The line never holds a secret or the digest of a plan. A test runs a goal, then the printed commands, and compares the plans and the ceremony records.
9. Each plan that signs keeps its own yes: the first eight characters of its digest ([record 0005](0005-a-ceremony-and-where-it-runs.md), rule 9). A goal with several ceremonies asks for each.
10. The present commands stay as the engine for scripts, with their words, exit codes and output. JSON output only gains members. A goal command is for a person: it has no `--confirm` and no JSON, and its text may change in every version.
11. `apply` stays the one act that signs what is wanted. `keys renew` is a goal above it and not a second act. This amends rule 16 of record 0005 and rule 30 of [record 0001](0001-what-ritueel-is.md).
12. The words `wizard` and `stop` leave the list of commands. Neither was built.
13. A goal that is not built is not in the help text. When a person types it, the command says "not built" and exits with the code of a usage error.
14. ritueel advises a practice before the first real root card, at the plan of that goal. It does not check whether one was held. This amends rule 24 of [record 0008](0008-a-persons-own-key.md).
15. `keys sign intermediate` signs the request of a service, so that the service can make its own certificates ([record 0024](0024-ritueel-also-signs-a-plain-request.md)). It gives the choices of the app in the same order: sluis, OpenBao or cert-manager; how to get the request, or "I have the file"; for a plain request the names and the use; the fingerprint to compare; the plan and its yes; how to install the answer. The making of a root ends with this command as the next step.

## Why

A person thinks "renew my keys" or "I lost a card". The present commands think in wanted files and what is not applied yet. That is right for a script and for a review, and hard for somebody who comes back once a year. For the first keys a person ran 17 commands and wrote 9 files by hand (counted on 29 December 2026).

The same names in the app, on the command line and in the guides mean that a person who knows one of them can use the others. Two nouns keep the first level short: over twenty words at the top would hide the few that matter.

The line "Same as" keeps the engine visible. It is how a person grows from the goals to a script, and it lets a test prove that both do the same.

Proposal: [#236](https://github.com/opwerm/ritueel/issues/236).

## What it costs

- Two layers of commands to test and to explain, and about ten new words.
- A goal command writes files for the person, so it must show what it wrote.
- The words of the present commands can hardly change, because scripts and the line "Same as" use them.
- A goal with several ceremonies asks for eight characters more than once.
- `practise` has two spellings in English, and people will type the other one.
- Nobody stops a person who makes real keys without a practice.

## Roads not taken

- **Flat verbs, such as `ritueel renew`.** Shorter to type, but over twenty words at the top level, and "lost" does not say whether it means a key or a card.
- **Only `--place` and a better `ritueel`.** Little to build, but the person still writes the wanted files by hand.
- **Goal commands in place of the present ones.** One layer, but scripts break, and a plan that is made on one computer could not run on another.
- **The guided mode as one command, `wizard`.** One word to learn, but it asks first what a person could have typed.
- **Kind and place in one word, such as `--template two-cards`.** One flag, but every new place needs a new word for each kind of key.
- **`keys add service`.** It fits beside `keys add`, but ritueel adds no key there, and a person who looks for "sign an intermediate" does not find it.
- **`keys sign` alone.** One word less, but it sounds as if ritueel signs files or mail.
- **`--home` for the place.** It was the first idea, but "home" is also the first screen and the person's own folder.
- **A goal command that a script can confirm.** Handy for tests, but then the text for people becomes a format that nobody may change.
- **A practice that is required before the first real card.** Safer, but ritueel cannot know what was done on another computer, and a false tick proves nothing.

## Not yet proven or only proposed

- **Not yet proven.** All goal commands. They are built after the first case of the app, and none exists today ([#8](https://github.com/opwerm/ritueel/issues/8)).
- **Not yet proven.** That the printed commands give the same plan. A plan draws its times and serial numbers once, so the test needs a fixed clock and fixed numbers ([#8](https://github.com/opwerm/ritueel/issues/8)).
- **Proposed.** The name `files calendar`, and flags that answer the questions of `keys sign intermediate` beforehand ([#14](https://github.com/opwerm/ritueel/issues/14)).
- **Proposed.** That `practice` answers like `practise` ([#14](https://github.com/opwerm/ritueel/issues/14)).
